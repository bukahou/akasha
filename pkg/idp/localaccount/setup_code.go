package localaccount

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// SetupReason 发设定码的原因 (字符串值稳定; 事件的 Reason)。
type SetupReason string

const (
	// SetupInvite 邀请 (新建的账号第一次设口令)。账号已经有口令时按 SetupReset 处理: 只寄已验证的邮箱
	SetupInvite SetupReason = "invite"
	// SetupReset 管理员发起的重置
	SetupReset SetupReason = "reset"
)

// SetupDelivery 设定码怎么交到本人手里 (字符串值稳定)。
type SetupDelivery string

const (
	// SetupSend 发到账号已验证的邮箱; 邀请另可发到还没验证的邮箱 (在请求里同步发, 失败原样返回)
	SetupSend SetupDelivery = "send"
	// SetupReturn 交回给调用方, 只这一次, 由管理员转交 (没配发信的部署只能这样)
	SetupReturn SetupDelivery = "return"
)

// SetupRequest 发一个设定码。
type SetupRequest struct {
	UserID   account.UserID
	Reason   SetupReason
	Delivery SetupDelivery
	// RevokeNow 立即去掉旧口令、作废停在待办上的登录, 踢掉全部会话并推进纪元。怀疑口令被盗时必须设它: 不设的话旧口令在设定码
	// 被用掉之前仍有效, 而口令一换设定码就作废 —— 知道旧口令的人自己改一次口令, 这个设定码就用不了了
	RevokeNow bool
	// Locale 收件人用哪种语言 (这封信, 与重置且交回时给本人的通知)。空 = Config.DefaultLocale, 不用管理员这次请求的语言
	Locale string
}

// SetupCode 发出去的设定码。
type SetupCode struct {
	// Code 设定码 (只在 SetupReturn 时有; 只交回这一次, 不得进日志)
	Code string
	// Identifier 本人凭码设口令时要报的登录名 (Registration.AcceptSetup 要它): 有用户名时是用户名, 否则是邮箱
	Identifier string
	// To 发往的地址 (SetupSend 时)
	To        string
	ExpiresAt time.Time
	// RevokedSessions RevokeNow 时吊销了几条会话
	RevokedSessions int
}

// IssueSetupCode 生成一次性的设定码 (高强度随机、默认 24 小时; 存法与验证码相同, 一人一码: 重发时旧码作废)。
// 本人凭「登录名 + 码」在 Registration.AcceptSetup 自己设口令 (过完整的口令策略)。发码之后账号的口令换过, 码就作废。
//
// 顺序: 账号存在且可用 → 读此刻的口令 (指纹记进码里; 已有口令的邀请从这里起按重置处理) → (SetupSend) 发信可用、账号有已验证的
// 邮箱 (邀请另可发到还没验证的邮箱) → 有能用来登录的标识 → 签发 → (SetupSend) 同步投递
// (没配发信 → delivery_unavailable; 投递失败 → delivery_failed) → (RevokeNow) 去掉旧口令、踢掉全部会话并推进纪元 →
// 事件 → (重置且交回给管理员时) 通知本人。
func (o *AdminOperations) IssueSetupCode(ctx context.Context, req SetupRequest) (*SetupCode, error) {
	a := o.a
	if a.setupCodes == nil || a.hasher == nil {
		return nil, configErr("设定码要 Codes 与 Passwords")
	}
	if req.UserID == "" || !slices.Contains([]SetupReason{SetupInvite, SetupReset}, req.Reason) ||
		!slices.Contains([]SetupDelivery{SetupSend, SetupReturn}, req.Delivery) {
		return nil, newError(CodeInvalidRequest, "要带用户编号、合法的原因与交付方式")
	}
	user, err := a.usableUser(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	ids, err := a.listIdentifiers(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	mark, err := a.currentPasswordMark(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	reason := req.Reason
	if mark != "" {
		reason = SetupReset
	}
	out, locale := &SetupCode{}, a.recipientLocale(req.Locale)
	if req.Delivery == SetupSend {
		if err := a.deliveryReady(ctx); err != nil {
			return nil, err
		}
		if out.To = setupAddress(ids, reason); out.To == "" {
			return nil, newError(CodeMethodNotAllowed, "账号没有能收邀请或重置的邮箱: 改用交回 (SetupReturn) 由管理员转交")
		}
	}
	if out.Identifier = a.setupIdentifier(ids, out.To); out.Identifier == "" {
		return nil, newError(CodeInvalidRequest, "账号没有能用来登录的标识, 凭设定码设了口令也登录不了")
	}
	code, err := a.setupCodes.Issue(ctx, string(messages.PurposeSetupPassword), string(user.ID), setupPayload(reason, mark, out.To))
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "签发设定码失败", err)
	}
	out.ExpiresAt = a.now().Add(a.policy.Codes.SetupTTL)
	if req.Delivery == SetupSend {
		m := messages.Message{Purpose: messages.PurposeSetupPassword, To: out.To, Code: code, Identifier: out.Identifier, ValidFor: a.policy.Codes.SetupTTL, Locale: locale}
		if err := a.deliver(ctx, m); err != nil {
			return nil, wrapError(CodeDeliveryFailed, "投递设定码失败", err)
		}
	} else {
		out.Code = code
	}
	if req.RevokeNow {
		if out.RevokedSessions, err = a.revokeForSetup(ctx, user.ID); err != nil {
			return nil, err
		}
	}
	a.emit(ctx, audit.Event{Kind: audit.SetupCodeIssued, UserID: user.ID, Reason: string(reason), Actor: actorOf(ctx), Detail: "delivery=" + string(req.Delivery)})
	if reason == SetupReset && req.Delivery == SetupReturn {
		a.notifyUser(ctx, user.ID, messages.NoticeSetupIssued, locale)
	}
	return out, nil
}

// setupAddress 设定码发到哪个地址: 账号已验证的邮箱; 邀请另可发到还没验证的邮箱 (本人凭码设口令时把它记成已验证:
// 码证明了拿到这封信的人)。重置只发到已验证的地址。没有时为空串。
func setupAddress(ids []IdentifierInfo, reason SetupReason) string {
	var unverified string
	for _, id := range ids {
		if id.Kind != IdentifierEmail || id.Value == "" {
			continue
		}
		if id.Verified {
			return id.Value
		}
		unverified = id.Value
	}
	if reason == SetupInvite {
		return unverified
	}
	return ""
}

// setupIdentifier 本人凭设定码设口令时报的登录名 (AcceptSetup 按它找得到这个账号的那一个): 策略允许用户名登录且有用户名
// 时是用户名; 否则是 (允许邮箱登录时的) 已验证邮箱; 再否则, 邀请发到了还没验证的邮箱、且 IdentifierStore 能按没验证的
// 邮箱找人时, 是那个地址。都没有时为空串 (凭码设了口令也登录不了)。
func (a *Accounts) setupIdentifier(ids []IdentifierInfo, sentTo string) string {
	usernameOK := slices.Contains(a.policy.Identifiers, IdentifierUsername)
	emailOK := slices.Contains(a.policy.Identifiers, IdentifierEmail)
	_, finder := a.cfg.Identifiers.(UnverifiedEmailFinder)
	var verified, unverified string
	for _, id := range ids {
		switch {
		case id.Value == "":
		case id.Kind == IdentifierUsername && usernameOK:
			return id.Value
		case id.Kind == IdentifierEmail && emailOK && id.Verified:
			verified = id.Value
		case id.Kind == IdentifierEmail && emailOK && id.Value == sentTo && finder:
			unverified = id.Value
		}
	}
	if verified != "" {
		return verified
	}
	return unverified
}

// setupPayload 设定码里记着的: 原因, 发码时那份口令的指纹 (空 = 没有口令), 与 (发信时) 发往的地址, 以空格分隔。
// 三样自己都不含空白 (地址规范化过)。
func setupPayload(reason SetupReason, mark, to string) string {
	return string(reason) + " " + mark + " " + to
}

func parseSetupPayload(p string) (reason SetupReason, mark, to string) {
	r, rest, _ := strings.Cut(p, " ")
	mark, to, _ = strings.Cut(rest, " ")
	return SetupReason(r), mark, to
}

// revokeForSetup RevokeNow: 去掉旧口令 (有的话)、踢掉全部会话并推进纪元。去不掉口令时报错 (怀疑被盗却留着旧口令,
// 比这次失败更糟); 吊销会话与纪元失败只发事件 (同改口令)。
func (a *Accounts) revokeForSetup(ctx context.Context, userID account.UserID) (int, error) {
	ctx, cancel := settling(ctx)
	defer cancel()
	local, _, err := a.localMethods(ctx, userID)
	if err != nil {
		return 0, err
	}
	if local > 0 {
		if err := a.cfg.Passwords.RemovePassword(ctx, userID); err != nil {
			return 0, wrapError(CodeLookupUnavailable, "去掉旧口令失败", err)
		}
		a.emit(ctx, audit.Event{Kind: audit.PasswordRemoved, UserID: userID, Actor: actorOf(ctx)})
	}
	n, _ := a.kickSessions(ctx, userID, "")
	a.emit(ctx, audit.Event{Kind: audit.SessionRevoked, UserID: userID, Reason: "setup_revoke_now", Count: n, Actor: actorOf(ctx)})
	return n, nil
}
