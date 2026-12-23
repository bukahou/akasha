package localaccount

import (
	"context"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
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

// issuedAt 新 access 令牌的签发时刻 (见 session.IssuedAt)。
func (e epochPair) issuedAt(now time.Time) time.Time { return session.IssuedAt(now, e.user, e.global) }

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
	case session.RevokedWithEveryone(rec.CreatedAt, ep.global):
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
//   - 重放 (这条有效会话用过的令牌): 刚换掉的那一张、又在重用宽限期内 → 交回已经发过的同一张 (换掉它的是提升会话时
//     不交: 只拒绝这一次, 多半是同时续期的另一个标签页); 否则吊销这个用户的全部会话并
//     推进纪元 (把拿着偷来令牌的一方踢出去; 代价是本人也要重新登录, 所以一定发事件)。
//   - 已登出 (会话已失效)、查无来历: 只拒绝这一次 (已登出的会话再来续期是正常事件, 吊销全部 = 把用户自己踢掉;
//     处置过一次的重放也归到这里, 同一张旧令牌再来不会反复踢人)。
func (a *Accounts) rotateMissed(ctx context.Context, rec SessionRecord, outcome RotateOutcome, presented session.RefreshToken, now time.Time) (*SessionTokens, error) {
	action := session.OnRotate(outcome, rec.RotatedAt, now, a.policy.Sessions.RefreshReuseGrace)
	if action == session.ActionReuseGrace {
		tokens, err := a.sameAgain(ctx, rec.UserID, presented, now, session.RefreshToken.Successor, func(SessionRecord) bool { return true })
		if err != nil || tokens != nil {
			return tokens, err
		}
		raised, err := a.replacedByElevation(ctx, rec.UserID, presented)
		if err != nil {
			return nil, err
		}
		if raised {
			a.emit(ctx, audit.Event{Kind: audit.SessionRefreshRejected, UserID: rec.UserID, Reason: reasonElevated})
			return nil, newError(CodeInvalidCredentials, "凭据无效")
		}
		// 交不回: 下一张这一刻刚被用过、会话刚失效, 或下一张不是由现在的密钥算出来的。再分辨一次, 这次不给宽限
		// (刚登出的只拒绝, 不能当成重放把别的设备也踢掉)
		next := presented.Successor(a.cfg.Keys.RefreshTokens.Current).Hashes()
		if rec, outcome, err = a.cfg.Sessions.RotateSession(ctx, presented.Hashes(), next, now, now, Device{}); err != nil {
			return nil, wrapError(CodeLookupUnavailable, "轮换会话失败", err)
		}
		if outcome == RotateRotated {
			return nil, a.lateRotate(ctx, rec, next.Token)
		}
		action = session.OnRotate(outcome, rec.RotatedAt, now, 0)
	}
	switch action {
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
				if _, err := session.RevokeUser(ctx, a.cfg.Epochs, string(rec.UserID), a.now()); err != nil {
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

// successor 由一张令牌算出下一张的办法: 续期与提升各有一种 (session.RefreshToken.Successor、ElevatedSuccessor)。
type successor func(presented session.RefreshToken, key []byte) session.RefreshToken

// replacedByElevation 换掉 presented 的是不是一次提升 (由它按提升的办法算出的那一张, 是一条有效会话当前的令牌)。
func (a *Accounts) replacedByElevation(ctx context.Context, userID account.UserID, presented session.RefreshToken) (bool, error) {
	for _, key := range a.refreshKeys() {
		rec, found, err := a.cfg.Sessions.FindSessionByHash(ctx, presented.ElevatedSuccessor(key).Hashes().Token)
		if err != nil {
			return false, wrapError(CodeLookupUnavailable, "查会话失败", err)
		}
		if found {
			return rec.UserID == userID, nil
		}
	}
	return false, nil
}

// refreshKeys 派生 refresh 的密钥: 先是现在的, 再是轮换之前的。
func (a *Accounts) refreshKeys() [][]byte {
	keys := a.cfg.Keys.RefreshTokens
	return append([][]byte{keys.Current}, keys.Previous...)
}

// nextRefresh 取代 presented 的下一张: 重用宽限开着时由它算出 (同一张再来, 算出的就是同一张), 没开时是随机数。
func (a *Accounts) nextRefresh(presented session.RefreshToken, next successor) (session.RefreshToken, error) {
	if a.policy.Sessions.RefreshReuseGrace > 0 {
		return next(presented, a.cfg.Keys.RefreshTokens.Current), nil
	}
	return randomNext(presented)
}

func randomNext(presented session.RefreshToken) (session.RefreshToken, error) {
	next, err := presented.Next()
	if err != nil {
		return session.RefreshToken{}, wrapError(CodeLookupUnavailable, "生成 refresh 令牌失败", err)
	}
	return next, nil
}

// sameAgain 重用宽限期内, 刚被换掉的 presented 又来了 (没收到响应就重试, 或几个请求同时续期): 由它算出的下一张 (先用现在的密钥、
// 再用轮换之前的) 仍是那条会话当前的令牌时, 交回这一张, 另签一张 access, 会话的行不动。next 是算下一张的办法, accept 是调用方另外的条件。
// 不在宽限期内、下一张已经被用过或会话已失效时返回 nil 与 nil。
//
// 纪元在查会话之前读: 这里之后没有写会话这一步来核对它还有效, 查到之后才被踢的会话, 签出的 access 要早于随后推进的纪元而失效。
func (a *Accounts) sameAgain(ctx context.Context, userID account.UserID, presented session.RefreshToken, now time.Time, next successor, accept func(SessionRecord) bool) (*SessionTokens, error) {
	ep := a.loadEpochs(ctx, userID)
	for _, key := range a.refreshKeys() {
		token := next(presented, key)
		hash := token.Hashes().Token
		rec, found, err := a.cfg.Sessions.FindSessionByHash(ctx, hash)
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "查会话失败", err)
		}
		if !found {
			continue
		}
		// 由 presented 算出的那一张是当前的 ⇒ 会话最近一次轮换换掉的就是 presented
		if rec.UserID != userID || !refreshreuse.Within(rec.RotatedAt, now, a.policy.Sessions.RefreshReuseGrace) || !accept(rec) {
			return nil, nil
		}
		if err := a.checkSession(ctx, rec, hash, now, ep); err != nil {
			return nil, err
		}
		out, err := a.signSession(ctx, rec, token, now, ep)
		if err != nil {
			return nil, err
		}
		a.emit(ctx, audit.Event{Kind: audit.SessionReuseGrace, UserID: rec.UserID})
		return out, nil
	}
	return nil, nil
}

// elevatedAgain 提升时交来的不是当前的令牌: 会话已经按同一个认证结果提升过、又在重用宽限期内 → 交回那次的令牌; 其余只拒绝。
func (a *Accounts) elevatedAgain(ctx context.Context, presented session.RefreshToken, auth Authentication, now time.Time) (*SessionTokens, error) {
	if a.policy.Sessions.RefreshReuseGrace > 0 {
		tokens, err := a.sameAgain(ctx, auth.UserID, presented, now, session.RefreshToken.ElevatedSuccessor, func(rec SessionRecord) bool {
			// 存储只存到整秒
			return rec.AuthenticatedAt.Unix() == auth.At.Unix() && rec.Level == auth.Level && slices.Equal(rec.Methods, auth.Methods)
		})
		if err != nil || tokens != nil {
			return tokens, err
		}
	}
	return nil, newError(CodeInvalidCredentials, "凭据无效")
}

// lateRotate 预查没找到、轮换却换到了: 存储前后不一致 (按契约, 查不到的会话 —— 已吊销、已过期 —— 轮换不了;
// 两者读的不是同一份数据, 或轮换的条件漏了过期)。这一条会话的有效性没法核对, 不签发: 吊销刚换上的这一条、
// 发事件、回 invalid_credentials (客户端重新登录)。
func (a *Accounts) lateRotate(ctx context.Context, rec SessionRecord, newHash []byte) error {
	return a.rejectSession(ctx, rec, newHash, audit.SessionRefreshRejected, reasonInconsistent)
}
