package localaccount

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
)

// 库管的会话 (可选整块: 给了 Config.Sessions 才有 Accounts.Sessions)。refresh 只存哈希; 每次续期轮换, 区分重放
// (吊销这个用户的全部会话) 与已登出 (只拒绝这一次)。access 令牌由应用经 Config.IssueAccess 签, 库只给签发时刻:
// 签发在轮换之前 (签不出来时 refresh 不动, 客户端可以原样重试)。

// SessionInfo 签 access 令牌要用的信息。
type SessionInfo struct {
	// SessionID 会话编号 (进令牌的 sid: 判定「当前会话是哪条」不需要 refresh 明文)
	SessionID string
	UserID    account.UserID
	// Auth 会话带着的认证信息 (auth_time、amr、等级)。AMR 由 Methods 与 Level 算出 (口令 pwd、TOTP otp, 二级加 mfa)
	Auth Authentication
}

// ClockSkewAllowance 几台机器的时钟差在这么多以内时, 吊销仍挡得住之前签的全部令牌: 库给的签发时刻因此比现在早这么多。
// 自己管会话、自己定 iat 的应用同样往前放这么多 (取它与 PasswordChanged.ReissueAt 里较晚的那个)。
const ClockSkewAllowance = session.ClockSkewAllowance

// IssueAccess 应用签 access 令牌: iat 用 issuedAt, 不要另取现在 (吊销纪元按它判)。它通常比现在早 ClockSkewAllowance;
// 刚吊销过之后签的定到纪元那一刻, 比现在晚不到一秒 (早了会当场失效; 同一秒里连着吊销过几次的, 每次再晚一秒) —— 所以 nbf
// 不要设成它, 有的核对方不认还没到的 nbf。
type IssueAccess func(ctx context.Context, s SessionInfo, issuedAt time.Time) (token string, expiresAt time.Time, err error)

// SessionTokens 交给客户端的一对令牌与会话记录。
type SessionTokens struct {
	Session SessionRecord
	// RefreshToken refresh 的明文: 只在这里出现一次, 不得进日志
	RefreshToken    string
	AccessToken     string
	AccessExpiresAt time.Time
	// IssuedAt access 令牌的签发时刻 (iat)
	IssuedAt time.Time
}

// SessionStart 认证走完之后建会话。
type SessionStart struct {
	// Auth 流程走完得到的认证结果 (要够新)。把 Step.Done 原样交进来: 存取过一遍 (如转成 JSON) 的认不出登录之后口令换过
	Auth   Authentication
	Device Device
}

// SessionRefresh 续期。
type SessionRefresh struct {
	RefreshToken string
	// Device 这次续期的设备信息 (轮换时一并更新)
	Device Device
}

// SessionElevate 近期认证之后更新会话带着的认证信息。
type SessionElevate struct {
	RefreshToken string
	// Auth StepUp 走完得到的认证结果 (要够新、是这条会话的人)
	Auth Authentication
}

// 会话事件的 Reason。
const (
	reasonSignedOut       = "signed_out"
	reasonRevoked         = "revoked"
	reasonRevokedOthers   = "revoked_others"
	reasonRevokedEveryone = "revoked_everyone"
	reasonMaxLifetime     = "max_lifetime"
	reasonIdle            = "idle"
	reasonLoggedOut       = "logged_out"
	reasonUnknown         = "unknown"
	reasonReplay          = "replay"
	reasonExpired         = "expired"
	reasonInconsistent    = "inconsistent_store"
	reasonMalformed       = "malformed"
	reasonElevated        = "elevated" // 提升会话之前的那一张, 重用宽限期内又来续期
)

// Start 建一条会话并签第一张 access 令牌。认证结果要够新 (近期认证的窗口内)、账号可用。
// 登录走完之后口令换过或被去掉 → invalid_credentials (重新登录)。
// 被拒或签不出 access 时刚建的会话立即作废, 返回错误 (签不出的, 应用拿着认证结果重来)。
func (s *SessionService) Start(ctx context.Context, req SessionStart) (*SessionTokens, error) {
	a := s.a
	if err := a.checkProof(req.Auth, "", AssuranceAAL1); err != nil {
		return nil, err
	}
	user, err := a.usableUser(ctx, req.Auth.UserID)
	if err != nil {
		return nil, err
	}
	token, err := session.NewRefreshToken()
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "生成 refresh 令牌失败", err)
	}
	now := a.now()
	ep := a.loadEpochs(ctx, user.ID)
	created := session.EstablishedAt(now, ep.global)
	hashes := token.Hashes()
	rec, err := a.cfg.Sessions.CreateSession(ctx, SessionRecord{
		UserID: user.ID, CreatedAt: created, LastActiveAt: now, RotatedAt: now, ExpiresAt: a.sessionExpiry(created, now), Device: req.Device,
		Methods: slices.Clone(req.Auth.Methods), Level: req.Auth.Level, AuthenticatedAt: req.Auth.At,
	}, hashes)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "建会话失败", err)
	}
	if rec.ID == "" {
		return nil, configErr("SessionStore.CreateSession 没有返回会话编号 (access 令牌的 sid 会是空的)")
	}
	out, err := a.signFirst(ctx, rec, token, now, ep, req.Auth)
	if err != nil {
		if rerr := a.cfg.Sessions.RevokeSessionByHash(ctx, hashes.Token); rerr != nil {
			return nil, errors.Join(err, wrapError(CodeLookupUnavailable, "作废签不出令牌的会话失败", rerr))
		}
		return nil, err
	}
	return out, nil
}

// signFirst 会话写进去之后: 再看一次账号能不能用, 比对口令, 签第一张 access。
//
// 换口令的一方先写口令、再踢会话、再推纪元; 封禁的一方先改账号状态、再踢会话、再推纪元。这里的次序让两边怎么交错都不留下
// 用得了的东西:
//   - 会话写进去之后才看账号状态、才比对口令: 这时还没变的, 对方踢会话时这一条已经在了;
//   - 纪元 (ep) 在建会话之前就读好: 之后才推的纪元读不到, 签发时刻不会被它往后挪 (见 session.IssuedAt), 签出的令牌早于它而
//     失效; 会话的建立时刻同样只被之前就有的全站纪元往后挪。
func (a *Accounts) signFirst(ctx context.Context, rec SessionRecord, refresh session.RefreshToken, now time.Time, ep epochPair, auth Authentication) (*SessionTokens, error) {
	if _, err := a.usableUser(ctx, rec.UserID); err != nil {
		return nil, err
	}
	if auth.passwordMark != nil {
		if _, err := a.samePassword(ctx, rec.UserID, *auth.passwordMark, staleSessionStart, newError(CodeInvalidCredentials, "凭据无效")); err != nil {
			return nil, err
		}
	}
	return a.signSession(ctx, rec, refresh, now, ep)
}

// Refresh 续期: 交旧的 refresh, 得到新的一对令牌。
//
// 顺序: 令牌的长度与字符集 (不对的不查库) → 按哈希找有效会话 → 没过期 (存储交出了过期的也不认)、账号可用、没超过总时长与闲置上限、不早于「登出所有人」的
// 时刻 → 签 access → 轮换 (单条原子语句)。找不到时由轮换的结果分辨: 这条会话用过的令牌、会话还有效 = 重放 (吊销这个用户的
// 全部会话并推进纪元; 刚换掉的那一张在重用宽限期内则交回已经发过的同一张); 会话已失效 = 已登出 (只拒绝这一次);
// 查无来历 = 只拒绝; 竟然换到了 = 存储前后不一致 (吊销这一条、拒绝)。
// 对外都是 invalid_credentials; 存储故障是 lookup_unavailable, 不当重放。
//
// 已知代价: 并发续期输掉的一方, 它已经签出的 access 在有效期内仍然有效 (反过来的顺序代价是 refresh 被白白烧掉)。
func (s *SessionService) Refresh(ctx context.Context, req SessionRefresh) (*SessionTokens, error) {
	a := s.a
	presented, ok := session.ParseRefreshToken(req.RefreshToken)
	if !ok {
		if req.RefreshToken != "" { // 没带令牌 (没登录的人) 不算一次被拒
			a.emit(ctx, audit.Event{Kind: audit.SessionRefreshRejected, Reason: reasonMalformed})
		}
		return nil, newError(CodeInvalidCredentials, "凭据无效")
	}
	old := presented.Hashes()
	now := a.now()
	rec, found, err := a.cfg.Sessions.FindSessionByHash(ctx, old.Token)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "查会话失败", err)
	}
	newToken, err := a.nextRefresh(presented, session.RefreshToken.Successor)
	if err != nil {
		return nil, err
	}
	next := newToken.Hashes()
	if !found {
		missed, outcome, err := a.cfg.Sessions.RotateSession(ctx, old, next, now.Add(a.policy.Sessions.RefreshTTL), now, req.Device)
		if err != nil {
			return nil, wrapError(CodeLookupUnavailable, "轮换会话失败", err)
		}
		if outcome == RotateRotated {
			return nil, a.lateRotate(ctx, missed, next.Token)
		}
		return a.rotateMissed(ctx, missed, outcome, presented, now)
	}
	ep := a.loadEpochs(ctx, rec.UserID)
	if err := a.checkSession(ctx, rec, old.Token, now, ep); err != nil {
		return nil, err
	}
	signed, err := a.signSession(ctx, rec, newToken, now, ep)
	if err != nil {
		return nil, err
	}
	rotated, outcome, err := a.cfg.Sessions.RotateSession(ctx, old, next, a.sessionExpiry(rec.CreatedAt, now), now, req.Device)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "轮换会话失败", err)
	}
	if outcome != RotateRotated {
		return a.rotateMissed(ctx, rotated, outcome, presented, now)
	}
	signed.Session = rotated
	return signed, nil
}

// End 自己登出: 吊销这一条会话。找不到不是错误 (登出是幂等的, 「这个令牌存不存在」也不该被问出来)。
// 已签出的 access 在有效期内仍然有效。
func (s *SessionService) End(ctx context.Context, refreshToken string) error {
	a := s.a
	token, ok := session.ParseRefreshToken(refreshToken)
	if !ok {
		return nil
	}
	hash := token.Hashes().Token
	rec, found, err := a.cfg.Sessions.FindSessionByHash(ctx, hash)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "查会话失败", err)
	}
	if err := a.cfg.Sessions.RevokeSessionByHash(ctx, hash); err != nil {
		return wrapError(CodeLookupUnavailable, "吊销会话失败", err)
	}
	if found {
		a.emit(ctx, audit.Event{Kind: audit.SessionRevoked, UserID: rec.UserID, Reason: reasonSignedOut, Count: 1})
	}
	return nil
}

// List 这个用户的有效会话。「哪一条是当前会话」由应用按 access 令牌里的 sid 判, 不要求客户端交 refresh。
func (s *SessionService) List(ctx context.Context, userID account.UserID) ([]SessionRecord, error) {
	if userID == "" {
		return nil, newError(CodeInvalidRequest, "要带用户编号")
	}
	list, err := s.a.cfg.Sessions.ListUserSessions(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "列出会话失败", err)
	}
	return list, nil
}

// Revoke 踢掉自己的一台设备 (会话编号必须是这个用户的, 否则什么都不做、不发事件)。那台设备已签出的 access 在有效期内
// 仍然有效。
func (s *SessionService) Revoke(ctx context.Context, userID account.UserID, sessionID string) error {
	a := s.a
	if userID == "" || sessionID == "" {
		return newError(CodeInvalidRequest, "要带用户编号与会话编号")
	}
	revoked, err := a.cfg.Sessions.RevokeSession(ctx, userID, sessionID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "吊销会话失败", err)
	}
	if revoked {
		a.emit(ctx, audit.Event{Kind: audit.SessionRevoked, UserID: userID, Reason: reasonRevoked, Count: 1})
	}
	return nil
}

// RevokeOthers 登出其它设备, 留下 keepSessionID 这一条。keep 不能为空 (要全部登出用 Admin.RevokeSessions):
// 空串的语义不清, 一个漏填的编号会把用户自己也踢掉。返回吊销的条数。
func (s *SessionService) RevokeOthers(ctx context.Context, userID account.UserID, keepSessionID string) (int, error) {
	a := s.a
	if userID == "" || keepSessionID == "" {
		return 0, newError(CodeInvalidRequest, "登出其它设备要带用户编号与要留下的会话编号")
	}
	n, err := a.cfg.Sessions.RevokeOtherSessions(ctx, userID, keepSessionID)
	if err != nil {
		return 0, wrapError(CodeLookupUnavailable, "吊销会话失败", err)
	}
	a.emit(ctx, audit.Event{Kind: audit.SessionRevoked, UserID: userID, Reason: reasonRevokedOthers, Count: n})
	return n, nil
}

// Elevate 近期认证 (StepUp) 走完之后: 会话记下新的认证信息 (方式、等级、认证时刻), 同时换新的 refresh
// (再认证之后换新令牌), 签一张带新信息的 access。认证结果要够新、是这条会话的人。
//
// 开着续期的重用宽限时, 换令牌的做法与续期相同: 没收到响应、拿旧的那一张与同一个认证结果再来, 交回已经发过的同一张。旧的那一张
// 是被一次续期换掉的 (会话还没提升) 时照旧只拒绝: 拿新的那一张与同一个认证结果再来即可。反过来, 拿提升之前的那一张来续期
// (Refresh) 得不到提升之后的会话: 宽限期内只拒绝, 过了就是重放。
func (s *SessionService) Elevate(ctx context.Context, req SessionElevate) (*SessionTokens, error) {
	a := s.a
	if err := a.checkProof(req.Auth, "", AssuranceAAL1); err != nil {
		return nil, err
	}
	presented, ok := session.ParseRefreshToken(req.RefreshToken)
	if !ok {
		return nil, newError(CodeInvalidCredentials, "凭据无效")
	}
	oldHash := presented.Hashes().Token
	now := a.now()
	rec, found, err := a.cfg.Sessions.FindSessionByHash(ctx, oldHash)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "查会话失败", err)
	}
	if !found {
		return a.elevatedAgain(ctx, presented, req.Auth, now)
	}
	if rec.UserID != req.Auth.UserID {
		return nil, newError(CodeReauthRequired, "凭证不是这条会话的人")
	}
	ep := a.loadEpochs(ctx, rec.UserID)
	if err := a.checkSession(ctx, rec, oldHash, now, ep); err != nil {
		return nil, err
	}
	newToken, err := a.nextRefresh(presented, session.RefreshToken.ElevatedSuccessor)
	if err != nil {
		return nil, err
	}
	raised := rec
	raised.Methods, raised.Level, raised.AuthenticatedAt = slices.Clone(req.Auth.Methods), req.Auth.Level, req.Auth.At
	signed, err := a.signSession(ctx, raised, newToken, now, ep)
	if err != nil {
		return nil, err
	}
	elevated, ok, err := a.cfg.Sessions.ElevateSession(ctx, rec.UserID, oldHash, newToken.Hashes(), raised.Methods, raised.Level, raised.AuthenticatedAt, now)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "更新会话失败", err)
	}
	if !ok {
		return a.elevatedAgain(ctx, presented, req.Auth, now)
	}
	signed.Session = elevated
	return signed, nil
}

// sessionAuth 会话记录 → 它带着的认证结果。amr 由方式与等级算出 (会话里只存方式与等级)。
func sessionAuth(rec SessionRecord) Authentication {
	var factors []flow.Factor
	for _, m := range rec.Methods {
		factors = append(factors, factorOf(m, rec.AuthenticatedAt))
	}
	amr := flow.AMR(factors)
	if rec.Level >= AssuranceAAL2 && !slices.Contains(amr, flow.AMRMultiFactor) {
		amr = append(amr, flow.AMRMultiFactor)
	}
	return Authentication{UserID: rec.UserID, At: rec.AuthenticatedAt, Methods: slices.Clone(rec.Methods), AMR: amr, Level: rec.Level}
}
