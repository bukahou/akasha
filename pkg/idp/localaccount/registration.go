package localaccount

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// RegistrationStart 自助注册的第一步: 发一个验证码到邮箱。
type RegistrationStart struct {
	// Username 用户名 (Policy.UsernameRequired 为 false 时可空)
	Username string
	Email    string
	// Challenge 页面交上来的人机验证结果
	Challenge string
}

// Start 自助注册的第一步 (只在 Policy.Registration = open 时可用)。
//
// 顺序: 发信可用吗 (在任何查找之前) → 用户名与邮箱的形状 → 人机验证 → 发码限量 → 用户名已占 → 明确拒绝
// (用户名本来就公开) → 邮箱已占 → 照常成功, 改为通知那个邮箱的主人 (请求方得不到「这个邮箱注册过」) →
// 在请求之外签发并投递验证码。
func (r *RegistrationFlows) Start(ctx context.Context, req RegistrationStart) error {
	a := r.a
	if a.policy.Registration != RegistrationOpen {
		return newError(CodeMethodNotAllowed, "没有开放自助注册")
	}
	if err := a.deliveryReady(ctx); err != nil {
		return err
	}
	email, username, err := a.registrationIdentifiers(req.Email, req.Username)
	if err != nil {
		return err
	}
	if err := a.checkChallenge(ctx, ChallengeRegister, req.Challenge, a.source(ctx), !a.policy.Challenge.SkipRegister); err != nil {
		return err
	}
	if err := a.allowSend(ctx, messages.PurposeRegister, email); err != nil {
		return err
	}
	if err := a.usernameFree(ctx, username); err != nil {
		return err
	}
	owner, _, taken, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierEmail, Value: email})
	if err != nil {
		return wrapError(CodeLookupUnavailable, "查询邮箱失败", err)
	}
	if taken {
		a.notifyAddress(ctx, owner, email, messages.NoticeExistingAccount, "")
		return nil
	}
	a.sendCodeLater(ctx, "", codeJob{codes: a.codes, purpose: messages.PurposeRegister, subject: email, to: email, ttl: a.policy.Codes.TTL})
	return nil
}

// registrationIdentifiers 注册的邮箱 (必填) 与用户名 (Policy.UsernameRequired 时必填) 的规范化与检查。
func (a *Accounts) registrationIdentifiers(rawEmail, rawUsername string) (email, username string, err error) {
	if email, err = normalizeEmail(rawEmail); err != nil {
		return "", "", err
	}
	if rawUsername == "" {
		if a.policy.UsernameRequired {
			return "", "", newError(CodeInvalidUsername, "用户名必填")
		}
		return email, "", nil
	}
	if username, err = normalizeUsername(a.policy.Username, rawUsername); err != nil {
		return "", "", err
	}
	return email, username, nil
}

// Registration 自助注册的第二步: 交验证码、口令与资料。
type Registration struct {
	Username string
	Email    string
	Code     string
	Password string
	// Name 显示名 (可空)
	Name string
	// AppData 应用自己的数据, 原样交给 CreateLocalUser (库不读它)
	AppData any
}

// Registered 注册的结果: 新账号, 与一个可以直接用来登录的 Step (有待办时是 StepNeedAction)。
type Registered struct {
	UserID account.UserID
	Step   *Step
}

// Complete 完成自助注册。
//
// 顺序: 准入 (在一切之前: 被拒的请求不碰存储, 也读不出「用户名已存在」) → 验码 (不消费) → 用户名已占 → username_taken
// (码没认领, 改个名再试) → 口令策略与泄露检查 → 哈希 → 认领码 (并发拿同一个码只有一方走得下去: 邮箱列没有唯一约束的
// 表里也只建一个号) → 建号 (撞唯一约束 → username_taken / email_taken; 码已作废, 从头注册) → 写口令 → 事件。
//
// 建号成功而写口令失败时返回 lookup_unavailable: 账号已在、没有口令、邮箱已验证, 本人可以走找回设口令。
func (r *RegistrationFlows) Complete(ctx context.Context, req Registration) (*Registered, error) {
	a := r.a
	if a.policy.Registration != RegistrationOpen {
		return nil, newError(CodeMethodNotAllowed, "没有开放自助注册")
	}
	email, err := normalizeEmail(req.Email)
	if err != nil {
		return nil, err
	}
	if err := a.Admit(ctx, AdmitRequest{Email: email}); err != nil {
		return nil, err
	}
	email, username, err := a.registrationIdentifiers(email, req.Username)
	if err != nil {
		return nil, err
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeRegister, email, req.Code)
	if err != nil {
		return nil, err
	}
	if err := a.usernameFree(ctx, username); err != nil {
		return nil, err
	}
	hash, advice, err := a.hashNewPassword(ctx, "", req.Password, []string{username, email})
	if err != nil {
		return nil, err
	}
	internalID, err := newInternalID()
	if err != nil {
		return nil, wrapError(CodeMisconfigured, "生成内部编号失败", err)
	}
	if err := a.claimCode(ctx, a.codes, proof, ""); err != nil {
		return nil, err
	}
	userID, err := a.cfg.Creator.CreateLocalUser(ctx, NewLocalUser{
		InternalID: internalID, Username: username, Email: email, EmailVerified: true, Name: req.Name, AppData: req.AppData,
	})
	if err != nil {
		return nil, creatorError(err)
	}
	now := a.now()
	if err := a.savePassword(ctx, userID, hash, now); err != nil {
		return nil, err
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountRegistered, UserID: userID, Method: string(MethodPassword)})
	user, err := a.cfg.Users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "账号已建好, 但读回失败 (让本人去登录)", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号已建好, 但应用把它算成不可用")
	}
	step, err := a.completeSignIn(ctx, user, []flow.Factor{factorOf(MethodPassword, now)}, false, advice)
	if err != nil {
		return nil, err
	}
	return &Registered{UserID: userID, Step: step}, nil
}

// usernameFree 用户名还没被占 (空 = 不要用户名)。已占 → username_taken (用户名本来就公开)。
func (a *Accounts) usernameFree(ctx context.Context, username string) error {
	if username == "" {
		return nil
	}
	_, _, taken, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierUsername, Value: username})
	if err != nil {
		return wrapError(CodeLookupUnavailable, "查询用户名失败", err)
	}
	if taken {
		return newError(CodeUsernameTaken, "用户名已被占用")
	}
	return nil
}

// creatorError 建号的错误: 撞唯一约束 (应用报成 username_taken / email_taken) 原样交回, 其余是存储故障。
func creatorError(err error) error {
	switch CodeOf(err) {
	case CodeUsernameTaken, CodeEmailTaken:
		return err
	default:
		return wrapError(CodeLookupUnavailable, "建号失败", err)
	}
}

// internalIDBytes 本地账号内部稳定标识的随机字节数。
const internalIDBytes = 32

// newInternalID 本地账号的内部稳定标识: 32 字节随机数的十六进制 (内置 Engine 时算 pairwise sub 用;
// 不由邮箱、用户名这类会变、会复用的值派生)。
func newInternalID() (string, error) {
	b := make([]byte, internalIDBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("读随机数: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// SetupAcceptance 凭设定码设口令 (邀请、管理员发起的重置都走这里)。
type SetupAcceptance struct {
	// Identifier 账号的登录名 (用户名或邮箱, 原文; 管理员转交设定码时一并告诉本人, 发信时信里写着收件地址)
	Identifier string
	Code       string
	Password   string
}

// AcceptSetup 凭设定码设口令, 设完可以直接登录。不论注册方式 (管理员发起的重置在「关闭注册」时也要能用)。
//
// 顺序: 来源维度已处于退避中 → throttled → 按登录名找人 (找不到时拿一个不存在的主体照样查一次码: 与码不对同一个回答,
// 存储调用也一样多) → 验码 (不消费; 码不对计进来源维度) → 账号可用吗 → 口令策略 → 认领码 → 写口令 →
// 吊销这个账号的全部会话并推进纪元 (原来的口令就此失效) → 清零账号维度的登录计数 → 通知。
func (r *RegistrationFlows) AcceptSetup(ctx context.Context, req SetupAcceptance) (*Step, error) {
	a := r.a
	if a.setupCodes == nil || a.hasher == nil {
		return nil, configErr("凭设定码设口令要 Codes 与 Passwords")
	}
	invalid := newError(CodeInvalidCode, "码无效或已过期")
	if req.Identifier == "" {
		return nil, invalid
	}
	gate, err := a.openSourceGate(ctx, string(messages.PurposeSetupPassword))
	if err != nil {
		return nil, err
	}
	userID, _, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, a.identifierFor(req.Identifier))
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "按登录名找人失败", err)
	}
	subject := noAccountSubject
	if found {
		subject = string(userID)
	}
	proof, err := a.verifyCode(ctx, a.setupCodes, messages.PurposeSetupPassword, subject, req.Code)
	if err != nil {
		return nil, gate.failed(ctx, err)
	}
	if err := gate.settle(ctx, true); err != nil {
		return nil, err
	}
	user, err := a.cfg.Users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	return a.resetPassword(ctx, user, req.Password, req.Identifier, resetBySetupCode, func() error {
		return a.claimCode(ctx, a.setupCodes, proof, userID)
	})
}
