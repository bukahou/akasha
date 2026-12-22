package localaccount

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
)

// 会话编排里的判断: 会话还能不能用、轮换没成时怎么处置、签发时刻。

// sessionExpiry 续期之后的过期时刻: refresh 滚动有效期, 但不超过会话从建立起的总时长上限。
func (a *Accounts) sessionExpiry(createdAt, now time.Time) time.Time {
	exp := now.Add(a.policy.Sessions.RefreshTTL)
	if limit := createdAt.Add(a.policy.Sessions.MaxLifetime); limit.Before(exp) {
		return limit
	}
	return exp
}

// epochPair 一个用户的吊销纪元与全站纪元 (没有时为零值)。
type epochPair struct{ user, global time.Time }

// loadEpochs 读两个纪元 (没配 Epochs 时都是零值)。查不了时发降级事件、按没有处理 (fail-open: 存储抖动不能变成全站掉线)。
func (a *Accounts) loadEpochs(ctx context.Context, userID account.UserID) epochPair {
	if a.cfg.Epochs == nil {
		return epochPair{}
	}
	load := func(key string) time.Time {
		t, found, err := a.cfg.Epochs.LoadEpoch(ctx, key)
		if err != nil {
			a.emit(ctx, audit.Event{Kind: audit.SessionRevocationCheckUnavailable, UserID: userID, Detail: err.Error()})
			return time.Time{}
		}
		if !found {
			return time.Time{}
		}
		return t
	}
	return epochPair{user: load(string(userID)), global: load(session.GlobalKey)}
}

// issuedAt 新 access 令牌的签发时刻: 现在; 刚推进过的纪元 (改口令、找回之后那一秒的下一秒起点) 比现在晚时取纪元 ——
// 否则与吊销同一秒签出的新令牌满足 iat < 纪元, 当场失效。
func (e epochPair) issuedAt(now time.Time) time.Time {
	at := now
	for _, t := range []time.Time{e.user, e.global} {
		if t.After(at) {
			at = t
		}
	}
	return at
}

// signSession 给会话签一张 access 令牌 (令牌与 refresh 明文一起交回)。签不出 → lookup_unavailable。
func (a *Accounts) signSession(ctx context.Context, rec SessionRecord, refresh session.RefreshToken, now time.Time, ep epochPair) (*SessionTokens, error) {
	at := ep.issuedAt(now)
	token, exp, err := a.cfg.IssueAccess(ctx, SessionInfo{SessionID: rec.ID, UserID: rec.UserID, Auth: sessionAuth(rec)}, at)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "签 access 令牌失败", err)
	}
	return &SessionTokens{Session: rec, RefreshToken: refresh.Plaintext(), AccessToken: token, AccessExpiresAt: exp, IssuedAt: at}, nil
}

// checkSession 一条有效会话现在还能不能续: 账号可用、没超过总时长与闲置上限、建立得不早于「登出所有人」的时刻。
// 不能 → 吊销这一条、发事件、invalid_credentials; 查用户失败 → lookup_unavailable (什么都不动)。
func (a *Accounts) checkSession(ctx context.Context, rec SessionRecord, hash []byte, now time.Time, ep epochPair) error {
	user, err := a.cfg.Users.GetLocalUser(ctx, rec.UserID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	p := a.policy.Sessions
	switch {
	case !now.Before(rec.ExpiresAt):
		// 存储只该交出有效的会话; 交出了过期的也不认
		return a.rejectSession(ctx, rec, hash, audit.SessionRefreshRejected, reasonExpired)
	case !user.Usable():
		return a.rejectSession(ctx, rec, hash, audit.SessionAccountInactive, "")
	case now.Sub(rec.CreatedAt) >= p.MaxLifetime:
		return a.rejectSession(ctx, rec, hash, audit.SessionRefreshRejected, reasonMaxLifetime)
	case p.IdleTimeout > 0 && now.Sub(rec.LastActiveAt) >= p.IdleTimeout:
		return a.rejectSession(ctx, rec, hash, audit.SessionRefreshRejected, reasonIdle)
	case !ep.global.IsZero() && rec.CreatedAt.Before(ep.global):
		return a.rejectSession(ctx, rec, hash, audit.SessionRefreshRejected, reasonRevokedEveryone)
	}
	return nil
}

// rejectSession 吊销这一条会话 (失败写进事件的 Detail)、发事件、回 invalid_credentials。
func (a *Accounts) rejectSession(ctx context.Context, rec SessionRecord, hash []byte, kind audit.Kind, reason string) error {
	ev := audit.Event{Kind: kind, UserID: rec.UserID, Reason: reason}
	if err := a.cfg.Sessions.RevokeSessionByHash(ctx, hash); err != nil {
		ev.Detail = "吊销失败: " + err.Error()
	}
	a.emit(ctx, ev)
	return newError(CodeInvalidCredentials, "凭据无效")
}

// rotateMissed 轮换没成 (旧哈希不是任何有效会话的当前哈希): 按结果处置。
//   - 重放 (这条有效会话用过的令牌): 刚换掉的那一张、又在重用宽限期内 → 按同一会话再发一次; 否则吊销这个用户的全部会话并
//     推进纪元 (把拿着偷来令牌的一方踢出去; 代价是本人也要重新登录, 所以一定发事件)。
//   - 已登出 (会话已失效)、查无来历: 只拒绝这一次 (已登出的会话再来续期是正常事件, 吊销全部 = 把用户自己踢掉;
//     处置过一次的重放也归到这里, 同一张旧令牌再来不会反复踢人)。
func (a *Accounts) rotateMissed(ctx context.Context, rec SessionRecord, outcome RotateOutcome, presented session.RefreshToken, now time.Time) (*SessionTokens, error) {
	switch session.OnRotate(outcome, rec.RotatedAt, now, a.policy.Sessions.RefreshReuseGrace) {
	case session.ActionGraceReissue:
		return a.graceReissue(ctx, rec, presented, now)
	case session.ActionRevokeAll:
		ctx, cancel := settling(ctx)
		defer cancel()
		ev := audit.Event{Kind: audit.SessionReplayDetected, UserID: rec.UserID}
		if rec.UserID != "" {
			n, err := a.cfg.Sessions.RevokeUserSessions(ctx, rec.UserID)
			ev.Count = n
			if err != nil {
				ev.Detail = "吊销失败: " + err.Error()
			}
			if a.cfg.Epochs != nil {
				if err := session.RevokeUser(ctx, a.cfg.Epochs, string(rec.UserID), a.now()); err != nil {
					a.emit(ctx, audit.Event{Kind: audit.SessionRevocationWriteFailed, UserID: rec.UserID, Detail: err.Error()})
				}
			}
		}
		a.emit(ctx, ev)
	default:
		reason := reasonUnknown
		if outcome == RotateRevoked {
			reason = reasonLoggedOut
		}
		a.emit(ctx, audit.Event{Kind: audit.SessionRefreshRejected, UserID: rec.UserID, Reason: reason})
	}
	return nil, newError(CodeInvalidCredentials, "凭据无效")
}

// graceReissue 刚被轮换掉的旧 refresh 在重用宽限期内又来了 (客户端没收到上一次的响应就重试): 按这条会话的当前状态
// 再发一次 —— 换一个新的当前哈希 (上一个哈希不动, 宽限期内再来仍认得), 签一张 access。上一次发出去、没被用过的那一张就此
// 作废: 它再来 (两个请求同时续期、各拿到一张时) 按重放处置。
func (a *Accounts) graceReissue(ctx context.Context, rec SessionRecord, presented session.RefreshToken, now time.Time) (*SessionTokens, error) {
	token, err := presented.Next()
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "生成 refresh 令牌失败", err)
	}
	next := token.Hashes()
	// 纪元在再发之前读 (与续期、建会话相同): 再发之后才推的纪元读不到, 签发时刻不会被它往后挪
	ep := a.loadEpochs(ctx, rec.UserID)
	re, ok, err := a.cfg.Sessions.ReissueSession(ctx, rec.ID, presented.Hashes().Token, next, now.Add(a.policy.Sessions.RefreshTTL), now)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "再发会话失败", err)
	}
	if !ok {
		a.emit(ctx, audit.Event{Kind: audit.SessionRefreshRejected, UserID: rec.UserID, Reason: reasonReplay})
		return nil, newError(CodeInvalidCredentials, "凭据无效")
	}
	if err := a.checkSession(ctx, re, next.Token, now, ep); err != nil {
		return nil, err
	}
	out, err := a.signSession(ctx, re, token, now, ep)
	if err != nil {
		return nil, err
	}
	a.emit(ctx, audit.Event{Kind: audit.SessionReuseGrace, UserID: re.UserID})
	return out, nil
}

// lateRotate 预查没找到、轮换却换到了: 存储前后不一致 (按契约, 查不到的会话 —— 已吊销、已过期 —— 轮换不了;
// 两者读的不是同一份数据, 或轮换的条件漏了过期)。这一条会话的有效性没法核对, 不签发: 吊销刚换上的这一条、
// 发事件、回 invalid_credentials (客户端重新登录)。
func (a *Accounts) lateRotate(ctx context.Context, rec SessionRecord, newHash []byte) error {
	return a.rejectSession(ctx, rec, newHash, audit.SessionRefreshRejected, reasonInconsistent)
}
