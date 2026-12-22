package localaccount

import (
	"context"
	"net/url"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/verification"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// usableUser 已认证的调用里取用户: 查不了 → lookup_unavailable; 没有 → user_not_found; 不可用 → account_disabled。
func (a *Accounts) usableUser(ctx context.Context, id account.UserID) (*account.User, error) {
	user, err := a.cfg.Users.GetLocalUser(ctx, id)
	switch {
	case err != nil:
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	case user == nil:
		return nil, newError(CodeUserNotFound, "用户不存在")
	case !user.Usable():
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	return user, nil
}

// StartEmailChange 改邮箱的第一步 (也用于给没有邮箱的账号加一个): 发一个验证码到新地址。不改库 —— 地址在验证之后
// 才写入。要近期认证。Policy.ConfirmOldEmail 开着且账号有已验证的邮箱时, 同时发一个确认码到旧地址。
//
// 顺序: 发信可用吗 → 凭证 (同一个人、够新) → 新地址的形状 → 账号可用吗 → 发码限量 (旧地址的先查: 它被限时不扣新地址的
// 名额) → 在请求之外签发并投递。
// 新地址已属别的账号时照常发码: 到确认那一步 (已证明是这个地址的主人) 才报 email_taken。
func (s *IdentifierSettings) StartEmailChange(ctx context.Context, proof Authentication, newAddress string) error {
	a := s.a
	if a.codes == nil || a.cfg.Identifiers == nil {
		return configErr("改邮箱要 Codes 与 Identifiers")
	}
	if err := a.deliveryReady(ctx); err != nil {
		return err
	}
	if err := a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return err
	}
	address, err := normalizeEmail(newAddress)
	if err != nil {
		return err
	}
	user, err := a.usableUser(ctx, proof.UserID)
	if err != nil {
		return err
	}
	old, err := a.verifiedEmail(ctx, user.ID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
	}
	if address == old {
		return newError(CodeInvalidRequest, "新地址与现在的已验证邮箱相同")
	}
	confirmOld := a.policy.ConfirmOldEmail && old != ""
	if confirmOld {
		if err := a.allowSend(ctx, messages.PurposeConfirmEmailChange, old); err != nil {
			return err
		}
	}
	if err := a.allowSend(ctx, messages.PurposeChangeEmail, address); err != nil {
		return err
	}
	if confirmOld {
		a.sendCodeLater(ctx, user.ID, codeJob{codes: a.codes, purpose: messages.PurposeConfirmEmailChange, subject: string(user.ID), payload: old, to: old, ttl: a.policy.Codes.TTL})
	}
	a.sendCodeLater(ctx, user.ID, codeJob{codes: a.codes, purpose: messages.PurposeChangeEmail, subject: string(user.ID), payload: address, to: address, ttl: a.policy.Codes.TTL})
	return nil
}

// EmailChangeConfirm 改邮箱的第二步。
type EmailChangeConfirm struct {
	UserID account.UserID
	// Code 发到新地址的验证码
	Code string
	// OldAddressCode 发到旧地址的确认码 (Policy.ConfirmOldEmail 开着、且账号原来有已验证的邮箱时必填)
	OldAddressCode string
	// KeepSession 当前设备的会话编号: 吊销其它会话时留下这一条; 空 = 全部吊销
	KeepSession string
}

// EmailChanged 改邮箱的结果。
type EmailChanged struct {
	// OldAddress 原来的已验证邮箱 (空 = 原来没有)
	OldAddress string
	NewAddress string
	// RevokedSessions 吊销了几条会话 (配了 Sessions 或 Revoker 时)
	RevokedSessions int
	// ReissueAt 给留下的会话重签 access 令牌时用的签发时刻 (同 PasswordChanged.ReissueAt)
	ReissueAt time.Time
}

// ConfirmEmailChange 验码并写入新地址 (记为已验证)。
//
// 顺序: 验新地址的码 (不消费; 码里记着新地址, 不让调用方再报一次) → 账号可用吗 → (开了旧地址确认时) 验旧地址的码,
// 码发往的地址仍是此刻的已验证邮箱 → 新地址已属别的账号 → email_taken → 认领码 (认领不到 → invalid_code, 什么都不写) →
// 写入 → 吊销其它会话
// (留下 KeepSession) 并把纪元推到下一秒起点 → 事件 → 通知旧地址 (不可关; 这是本人知道「找回地址被换了」的唯一途径)。
func (s *IdentifierSettings) ConfirmEmailChange(ctx context.Context, req EmailChangeConfirm) (*EmailChanged, error) {
	a := s.a
	if a.codes == nil || a.cfg.Identifiers == nil {
		return nil, configErr("改邮箱要 Codes 与 Identifiers")
	}
	if req.UserID == "" {
		return nil, newError(CodeInvalidRequest, "改邮箱要带用户编号")
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeChangeEmail, string(req.UserID), req.Code)
	if err != nil {
		return nil, err
	}
	user, err := a.usableUser(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	old, err := a.verifiedEmail(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取账号的邮箱失败", err)
	}
	newAddr := proof.Payload
	if newAddr == old {
		return nil, newError(CodeInvalidRequest, "新地址与现在的已验证邮箱相同")
	}
	var oldProof *verification.Proof
	if a.policy.ConfirmOldEmail && old != "" {
		p, err := a.verifyCode(ctx, a.codes, messages.PurposeConfirmEmailChange, string(user.ID), req.OldAddressCode)
		if err != nil {
			return nil, err
		}
		if p.Payload != old {
			return nil, a.codeAddressMoved(ctx, user.ID, messages.PurposeConfirmEmailChange)
		}
		oldProof = &p
	}
	if err := a.emailFree(ctx, user.ID, newAddr); err != nil {
		return nil, err
	}
	ctx, cancel := settling(ctx)
	defer cancel()
	if err := a.claimCode(ctx, a.codes, proof, user.ID); err != nil {
		return nil, err
	}
	if oldProof != nil {
		if err := a.claimCode(ctx, a.codes, *oldProof, user.ID); err != nil {
			return nil, err
		}
	}
	if err := a.saveVerifiedEmail(ctx, user.ID, newAddr); err != nil {
		return nil, err
	}
	out := &EmailChanged{OldAddress: old, NewAddress: newAddr}
	out.RevokedSessions, out.ReissueAt = a.kickSessions(ctx, user.ID, req.KeepSession)
	a.emit(ctx, audit.Event{Kind: audit.EmailChanged, UserID: user.ID, Count: out.RevokedSessions})
	if old != "" {
		a.notifyAddress(ctx, user.ID, messages.Message{Notice: messages.NoticeEmailChanged, To: old, NewAddress: newAddr, Locale: a.locale(ctx)})
	}
	return out, nil
}

// emailFree 地址没有被别的账号占着 (库自己先查: 表里没有唯一约束的应用也挡得住)。已属别的账号 → email_taken
// (调用方已证明是这个地址的主人, 明说无妨)。
func (a *Accounts) emailFree(ctx context.Context, userID account.UserID, address string) error {
	owner, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierEmail, Value: address})
	if err != nil {
		return wrapError(CodeLookupUnavailable, "查询邮箱失败", err)
	}
	if found && owner.UserID != userID {
		return newError(CodeEmailTaken, "邮箱已被占用")
	}
	return nil
}

// saveVerifiedEmail 把 address 记成这个账号已验证的邮箱; 表里的唯一约束兜底 (撞了同样报 email_taken)。
func (a *Accounts) saveVerifiedEmail(ctx context.Context, userID account.UserID, address string) error {
	if err := a.cfg.Identifiers.SaveIdentifier(ctx, userID, IdentifierInfo{Kind: IdentifierEmail, Value: address, Verified: true}); err != nil {
		if CodeOf(err) == CodeEmailTaken {
			return err
		}
		return wrapError(CodeLookupUnavailable, "写入邮箱失败", err)
	}
	return nil
}

// ChangeUsername 改用户名。要近期认证; 新用户名按注册时的规则规范化与检查; Hooks.BeforeUsernameChange 可以否决
// (它的错误原样交还); 已属别的账号 → username_taken。与现在的相同时什么都不做。不吊销会话、不发通知。
func (s *IdentifierSettings) ChangeUsername(ctx context.Context, proof Authentication, username string) error {
	a := s.a
	if a.cfg.Identifiers == nil {
		return configErr("改用户名要 Identifiers")
	}
	if err := a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return err
	}
	name, err := normalizeUsername(a.policy.Username, username)
	if err != nil {
		return err
	}
	user, err := a.usableUser(ctx, proof.UserID)
	if err != nil {
		return err
	}
	ids, err := a.listIdentifiers(ctx, user.ID)
	if err != nil {
		return wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	for _, id := range ids {
		if id.Kind == IdentifierUsername && id.Value == name {
			return nil
		}
	}
	if hook := a.cfg.Hooks.BeforeUsernameChange; hook != nil {
		if err := hook(ctx, user.ID, name); err != nil {
			return err
		}
	}
	owner, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierUsername, Value: name})
	if err != nil {
		return wrapError(CodeLookupUnavailable, "查询用户名失败", err)
	}
	if found && owner.UserID != user.ID {
		return newError(CodeUsernameTaken, "用户名已被占用")
	}
	if err := a.cfg.Identifiers.SaveIdentifier(ctx, user.ID, IdentifierInfo{Kind: IdentifierUsername, Value: name, Verified: true}); err != nil {
		if CodeOf(err) == CodeUsernameTaken {
			return err
		}
		return wrapError(CodeLookupUnavailable, "写入用户名失败", err)
	}
	a.emit(ctx, audit.Event{Kind: audit.UsernameChanged, UserID: user.ID})
	return nil
}

// 资料的上限 (挡住超大的输入; 显示名按字符数, 头像地址按字节数)。
const (
	maxProfileNameRunes = 128
	maxAvatarURLBytes   = 2048
)

// UpdateProfile 改资料 (显示名、头像、应用自己的数据)。不要近期认证 (资料不是凭据)。
// 显示名不得含控制字符、不超过 128 个字符; 头像地址要是 http(s) 的绝对地址 (空串 = 去掉)。
func (s *IdentifierSettings) UpdateProfile(ctx context.Context, userID account.UserID, p ProfileUpdate) error {
	a := s.a
	if a.cfg.Profiles == nil {
		return configErr("改资料要 Profiles")
	}
	if userID == "" {
		return newError(CodeInvalidRequest, "改资料要带用户编号")
	}
	if err := checkProfile(p); err != nil {
		return err
	}
	if _, err := a.usableUser(ctx, userID); err != nil {
		return err
	}
	if err := a.cfg.Profiles.UpdateLocalProfile(ctx, userID, p); err != nil {
		return wrapError(CodeLookupUnavailable, "写入资料失败", err)
	}
	a.emit(ctx, audit.Event{Kind: audit.ProfileUpdated, UserID: userID})
	return nil
}

func checkProfile(p ProfileUpdate) error {
	if p.Name != nil {
		if utf8.RuneCountInString(*p.Name) > maxProfileNameRunes || !utf8.ValidString(*p.Name) {
			return newError(CodeInvalidRequest, "显示名太长或不是合法的 UTF-8")
		}
		for _, r := range *p.Name {
			if unicode.IsControl(r) {
				return newError(CodeInvalidRequest, "显示名含控制字符")
			}
		}
	}
	if p.AvatarURL != nil && *p.AvatarURL != "" {
		u, err := url.Parse(*p.AvatarURL)
		if len(*p.AvatarURL) > maxAvatarURLBytes || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return newError(CodeInvalidRequest, "头像地址要是 http(s) 的绝对地址")
		}
	}
	return nil
}
