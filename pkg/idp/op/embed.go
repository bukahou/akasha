package op

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// # 内置形: 应用确认身份之后续跑停车的授权请求
//
// 与 CompleteAuthorize / ApproveAuthorize / DenyAuthorize 同一套判据 (重新校验客户端、回调地址、
// 资源; 用户不可用即回投 access_denied; 该问同意就问), 区别只在两处:
//   - 不写 HTTP 响应, 把浏览器该去的地址交回: 应用的页面可能用脚本调后端, 302 会被它跟随
//   - 不把人送去库的同意页: 要问时交回要给用户看的内容, 由应用自己画, 用户决定后应用再调回来
//
// 能回投的失败都变成回调地址 (带 error); 不能回投的 (认不出客户端、回调地址不在登记里、
// 按网址认的客户端取不到说明文档) 返回 *ParkedError, 应用在自己的页面上说明。

// ParkedError 停车的授权请求不能续跑, 也不能回投给客户端 (目标地址不可信)。应用在自己的页面上说明。
type ParkedError struct {
	// Code / Desc 协议错误 (英文 ASCII), 给开发者看
	Code, Desc string
	// ClientMetadata 按网址认的客户端取不到说明文档或文档不合格; Transient = 稍后重试可能就好
	ClientMetadata, Transient bool
}

func (e *ParkedError) Error() string {
	if e.ClientMetadata {
		return "按网址认的客户端不可用"
	}
	return "授权请求不合法且不能回投: " + e.Code + ": " + e.Desc
}

// ErrReauthenticate 用户的登录时刻早于这次授权请求允许的 (max_age): 应用要让用户重新确认身份,
// 再拿新的登录时刻续跑。
var ErrReauthenticate = errors.New("登录时刻超出了授权请求允许的 max_age, 要重新确认身份")

// errBadAuthTime 应用给的登录时刻为零值或在将来。
var errBadAuthTime = errors.New("登录时刻为零值或在将来")

// authTimeSkew 应用给的登录时刻最多可以比本机时钟晚多少 (两台机器的时钟误差)。
const authTimeSkew = time.Minute

// Resume 续跑的结果: RedirectURL 与 Consent 恰好一个非空。
type Resume struct {
	// RedirectURL 把浏览器送到这里 (客户端的回调地址, 带授权码或错误)
	RedirectURL string
	// Consent 要问用户: 给用户看的内容。用户允许后调 ApproveParked, 拒绝后调 DenyParked
	Consent *consent.Prompt
}

// ResumeParked 应用确认了 userID (在 authTime 登录) 之后续跑停车的请求 next (在 parkedAt 停车)。
func (h *Handler) ResumeParked(ctx context.Context, next string, userID account.UserID, authTime, parkedAt time.Time) (*Resume, error) {
	return h.ResumeParkedFor(ctx, next, userID, SignedIn{At: authTime}, parkedAt)
}

// ResumeParkedFor 同 ResumeParked, 另带认证方式 (who.AMR 进签出的 id_token)。
func (h *Handler) ResumeParkedFor(ctx context.Context, next string, userID account.UserID, who SignedIn, parkedAt time.Time) (*Resume, error) {
	if _, err := JoinAMR(who.AMR); err != nil {
		return nil, err
	}
	authTime := who.At
	a, u, target, err := h.parkedForUser(ctx, next, userID, authTime, parkedAt)
	if err != nil {
		return nil, err
	}
	if target != "" {
		return &Resume{RedirectURL: target}, nil
	}
	ask, err := h.needsConsent(ctx, a, userID)
	if err != nil {
		return nil, err
	}
	if ask {
		return &Resume{Consent: h.describe(a, u)}, nil
	}
	target, err = h.issueCodeURL(ctx, a, userID, who)
	if err != nil {
		return nil, err
	}
	return &Resume{RedirectURL: target}, nil
}

// ApproveParked 用户在应用画的同意界面上点了允许: 重新校验, 内容与用户看到的 (shownScope) 不同时
// 返回 ErrPromptChanged; 否则 record 记下同意 (记不下来就不签), 再签授权码, 返回回调地址。
// 不再问 (同意刚给过)。
// 停车的时刻 parkedAt 由同意凭证带来: 用户在同意界面停留多久都不影响 max_age 的判断。
func (h *Handler) ApproveParked(ctx context.Context, next string, userID account.UserID, authTime, parkedAt time.Time,
	shownScope string, record func(*consent.Prompt) error) (string, error) {
	return h.ApproveParkedFor(ctx, next, userID, SignedIn{At: authTime}, parkedAt, shownScope, record)
}

// ApproveParkedFor 同 ApproveParked, 另带认证方式 (who.AMR 进签出的 id_token)。
func (h *Handler) ApproveParkedFor(ctx context.Context, next string, userID account.UserID, who SignedIn, parkedAt time.Time,
	shownScope string, record func(*consent.Prompt) error) (string, error) {
	if _, err := JoinAMR(who.AMR); err != nil {
		return "", err
	}
	a, u, target, err := h.parkedForUser(ctx, next, userID, who.At, parkedAt)
	if err != nil || target != "" {
		return target, err
	}
	p := h.describe(a, u)
	if p.Scope != shownScope {
		return "", ErrPromptChanged
	}
	if err := record(p); err != nil {
		return "", err
	}
	return h.issueCodeURL(ctx, a, userID, who)
}

// ErrPromptChanged 用户看到之后, 授权的内容变了 (资源登记改了范围等): 要重新给用户看。
var ErrPromptChanged = errors.New("授权的内容在用户看到之后变了, 要重新问")

// ParkedView DescribeParked 的结果, 三种之一:
//   - 正常: Prompt 是给用户看的内容, RedirectURL 为空
//   - 请求已失效但能回投: RedirectURL 是回投的地址, Prompt 为 nil
//   - 用户不可用 (不存在或已停用): UserUnavailable, RedirectURL 是 access_denied 的回投 (说明是账号停用),
//     Prompt 只有这次授权的客户端、资源与范围 (给留痕用, 不含账号的资料)
type ParkedView struct {
	Prompt          *consent.Prompt
	RedirectURL     string
	UserUnavailable bool
}

// DescribeParked 停车的请求给 userID 看的内容 (不论要不要问)。请求已失效又不能回投时返回 *ParkedError。
func (h *Handler) DescribeParked(ctx context.Context, next string, userID account.UserID) (*ParkedView, error) {
	a, q, err := h.parkedAuthorization(ctx, next)
	if err != nil {
		target, perr := h.parkedFailure(ctx, q, err)
		if perr != nil {
			return nil, perr
		}
		return &ParkedView{RedirectURL: target}, nil
	}
	u, err := h.svc.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !u.Usable() {
		target, err := h.denyURL(ctx, a, ErrCodeAccessDenied, accountDisabledDesc)
		if err != nil {
			return nil, err
		}
		return &ParkedView{Prompt: h.describe(a, &account.User{}), RedirectURL: target, UserUnavailable: true}, nil
	}
	return &ParkedView{Prompt: h.describe(a, u)}, nil
}

// DenyParked 把拒绝回投给客户端 (用户拒绝、应用不让继续)。errCode 与 desc 由调用方核对过。
func (h *Handler) DenyParked(ctx context.Context, next, errCode, desc string) (string, error) {
	a, q, err := h.parkedAuthorization(ctx, next)
	if err != nil {
		return h.parkedFailure(ctx, q, err)
	}
	return h.denyURL(ctx, a, errCode, desc)
}

// accountDisabledDesc 账号不可用时回投的说明 (与上游登录回来发现账号被封禁时相同)。
const accountDisabledDesc = "the account is disabled"

// parkedForUser 续跑前的共同核对: 解析并重新校验停车的请求; 登录时刻合法且满足 max_age; 用户存在且可用。
// 请求已失效但能回投, 或用户不可用 (回投 access_denied) 时 target 非空。
//
// max_age (OIDC Core §3.1.2.1) 的判据: 这次请求停车之后才登录的 (登录时刻不早于停车时刻) 就算满足 ——
// 用户正是为这次请求登录的; 否则登录到现在不能超过 max_age。只按「到现在多久」判时, max_age=0 永远
// 不满足 (刚登录也已过去几纳秒), 用户会陷入「登录 → 续跑 → 再登录」的循环。停车时刻是整秒 (句柄里存的),
// 同一秒内略早的登录也算在停车之后。
func (h *Handler) parkedForUser(ctx context.Context, next string, userID account.UserID, authTime, parkedAt time.Time) (
	a *authorization, u *account.User, target string, err error) {
	if authTime.IsZero() || authTime.After(time.Now().Add(authTimeSkew)) {
		return nil, nil, "", errBadAuthTime
	}
	a, q, err := h.parkedAuthorization(ctx, next)
	if err != nil {
		target, err = h.parkedFailure(ctx, q, err)
		return nil, nil, target, err
	}
	signedInForThis := !parkedAt.IsZero() && !authTime.Before(parkedAt)
	if maxAge, ok := maxAgeOf(q); ok && !signedInForThis && time.Since(authTime) > maxAge {
		return nil, nil, "", ErrReauthenticate
	}
	u, err = h.svc.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, nil, "", err
	}
	if !u.Usable() {
		target, err = h.denyURL(ctx, a, ErrCodeAccessDenied, accountDisabledDesc)
		return nil, nil, target, err
	}
	return a, u, "", nil
}

// maxAgeOf 授权请求的 max_age (OIDC Core §3.1.2.1): 只出现一次、是非负整数 (秒) 时才算数。
// 不合规的值不拒绝请求 —— 与挂在上游的形态一致 (那里每次都重新认证, 不看它)。
func maxAgeOf(q url.Values) (time.Duration, bool) {
	if len(q["max_age"]) != 1 {
		return 0, false
	}
	n, err := strconv.ParseInt(q.Get("max_age"), 10, 64)
	if err != nil || n < 0 || n > int64(maxMaxAge/time.Second) {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

// maxMaxAge max_age 认的上限 (再大就等于不限)。
const maxMaxAge = 10 * 365 * 24 * time.Hour

// parkedFailure 停车的请求已失效: 能回投就返回回投的地址, 不能就返回 *ParkedError。连解析都失败的
// (q 为 nil) 是内部错误。
func (h *Handler) parkedFailure(ctx context.Context, q url.Values, err error) (string, error) {
	if q == nil {
		return "", err
	}
	h.log().WarnContext(ctx, "停车的 authorize 请求已失效", "err", err)
	var mf *clientMetadataFailure
	if errors.As(err, &mf) {
		return "", &ParkedError{ClientMetadata: true, Transient: mf.cause.Transient}
	}
	ae := h.authorizeErrorOf(ctx, err)
	if target, ok := h.rejectionTarget(ctx, q, ae); ok {
		return target, nil
	}
	return "", &ParkedError{Code: ae.Code, Desc: ae.Desc}
}

// denyURL 把错误回投给这次授权的客户端的地址。
func (h *Handler) denyURL(ctx context.Context, a *authorization, errCode, desc string) (string, error) {
	req := a.req
	target, err := ErrorRedirectURL(req.RedirectURI, &AuthorizeError{Code: errCode, Desc: desc}, req.State, h.issuer)
	if err != nil {
		return "", fmt.Errorf("回投 authorize 拒绝失败: %w", err)
	}
	h.log().InfoContext(ctx, "回投 authorize 拒绝", "error", errCode, "client_id", req.ClientID)
	return target, nil
}

// issueCodeURL 签授权码, 返回带着它的回调地址。
func (h *Handler) issueCodeURL(ctx context.Context, a *authorization, userID account.UserID, who SignedIn) (string, error) {
	req := a.req
	code, err := h.svc.IssueCodeFor(ctx, req, userID, who)
	if err != nil {
		return "", fmt.Errorf("签发授权码失败: %w", err)
	}
	h.log().InfoContext(ctx, "签发授权码", "client_id", req.ClientID)
	target, err := CodeRedirectURL(req.RedirectURI, code, req.State, h.issuer)
	if err != nil {
		// code 已签发但送不回去 —— 它 60 秒后自然过期, 无需额外清理
		return "", fmt.Errorf("回跳 RP 失败: %w", err)
	}
	return target, nil
}
