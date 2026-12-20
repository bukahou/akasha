package localaccount

import (
	"context"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// SetupReason 发设定码的原因 (字符串值稳定; 事件的 Reason)。
type SetupReason string

const (
	// SetupInvite 邀请 (新建的账号第一次设口令)
	SetupInvite SetupReason = "invite"
	// SetupReset 管理员发起的重置
	SetupReset SetupReason = "reset"
)

// SetupDelivery 设定码怎么交到本人手里 (字符串值稳定)。
type SetupDelivery string

const (
	// SetupSend 发到账号已验证的邮箱 (在请求里同步发, 失败原样返回)
	SetupSend SetupDelivery = "send"
	// SetupReturn 交回给调用方, 只这一次, 由管理员转交 (没配发信的部署只能这样)
	SetupReturn SetupDelivery = "return"
)

// SetupRequest 发一个设定码。
type SetupRequest struct {
	UserID   account.UserID
	Reason   SetupReason
	Delivery SetupDelivery
	// RevokeNow 立即去掉旧口令并踢掉全部会话、推进纪元 (怀疑被盗时用); 否则旧口令在设定码被用掉之前仍有效
	RevokeNow bool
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
// 本人凭「登录名 + 码」在 Registration.AcceptSetup 自己设口令 (过完整的口令策略)。
//
// 顺序: 账号存在且可用 → 有能用来登录的标识 → (SetupSend) 发信可用、账号有已验证的邮箱 → 签发 → (SetupSend) 同步投递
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
	out := &SetupCode{Identifier: a.loginIdentifierOf(ids)}
	if out.Identifier == "" {
		return nil, newError(CodeInvalidRequest, "账号没有能用来登录的标识, 凭设定码设了口令也登录不了")
	}
	if req.Delivery == SetupSend {
		if err := a.deliveryReady(ctx); err != nil {
			return nil, err
		}
		if out.To, err = a.verifiedEmail(ctx, user.ID); err != nil {
			return nil, wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
		}
		if out.To == "" {
			return nil, newError(CodeMethodNotAllowed, "账号没有已验证的邮箱: 改用交回 (SetupReturn) 由管理员转交")
		}
	}
	code, err := a.setupCodes.Issue(ctx, string(messages.PurposeSetupPassword), string(user.ID), "")
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "签发设定码失败", err)
	}
	out.ExpiresAt = a.now().Add(a.policy.Codes.SetupTTL)
	if req.Delivery == SetupSend {
		m := messages.Message{Purpose: messages.PurposeSetupPassword, To: out.To, Code: code, ValidFor: a.policy.Codes.SetupTTL, Locale: a.locale(ctx)}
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
	a.emit(ctx, audit.Event{Kind: audit.SetupCodeIssued, UserID: user.ID, Reason: string(req.Reason), Actor: actorOf(ctx), Detail: "delivery=" + string(req.Delivery)})
	if req.Reason == SetupReset && req.Delivery == SetupReturn {
		a.notifyUser(ctx, user.ID, messages.NoticeSetupIssued)
	}
	return out, nil
}

// loginIdentifierOf 本人凭设定码设口令时报的登录名: 策略允许用户名登录且有用户名时是用户名, 否则是 (允许邮箱登录时的) 邮箱。
func (a *Accounts) loginIdentifierOf(ids []IdentifierInfo) string {
	for _, kind := range []IdentifierKind{IdentifierUsername, IdentifierEmail} {
		if !slices.Contains(a.policy.Identifiers, kind) {
			continue
		}
		for _, id := range ids {
			if id.Kind == kind && id.Value != "" {
				return id.Value
			}
		}
	}
	return ""
}

// revokeForSetup RevokeNow: 去掉旧口令 (有的话)、踢掉全部会话并推进纪元。去不掉口令时报错 (怀疑被盗却留着旧口令,
// 比这次失败更糟); 吊销会话与纪元失败只发事件 (同改口令)。
func (a *Accounts) revokeForSetup(ctx context.Context, userID account.UserID) (int, error) {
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
	n, _ := a.kickSessions(ctx, userID, "", a.now())
	a.emit(ctx, audit.Event{Kind: audit.SessionRevoked, UserID: userID, Reason: "setup_revoke_now", Count: n, Actor: actorOf(ctx)})
	return n, nil
}
