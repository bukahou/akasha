package localaccount

import (
	"context"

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
// 顺序: 发信可用吗 (在任何查找之前) → 用户名与邮箱的形状 → 人机验证 → 准入 (只给邮箱; 名单外的人不收码) → 用户名已占 →
// 明确拒绝 (用户名本来就公开; 一封信都没发, 不扣发信名额) → 发码限量 → 邮箱已占 → 照常成功, 改为通知那个邮箱的主人 (寄到
// 账号存着的地址, 不是提交的写法; 请求方得不到「这个邮箱注册过」) → 在请求之外签发并投递验证码。
func (r *RegistrationFlows) Start(ctx context.Context, req RegistrationStart) error {
	a := r.a
	if a.policy.Registration != RegistrationOpen {
		return newError(CodeMethodNotAllowed, "没有开放自助注册")
	}
	if err := a.deliveryReady(ctx); err != nil {
		return err
	}
	email, _, err := a.registrationIdentifiers(req.Email, req.Username)
	if err != nil {
		return err
	}
	if err := a.checkChallenge(ctx, ChallengeRegister, req.Challenge, a.source(ctx), !a.policy.Challenge.SkipRegister); err != nil {
		return err
	}
	if err := a.Admit(ctx, AdmitRequest{Email: email}); err != nil {
		return err
	}
	if err := a.usernameFree(ctx, req.Username, ""); err != nil {
		return err
	}
	if err := a.allowSend(ctx, messages.PurposeRegister, email); err != nil {
		return err
	}
	owner, taken, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierEmail, Value: email})
	if err != nil {
		return wrapError(CodeLookupUnavailable, "查询邮箱失败", err)
	}
	if taken {
		// 收件地址在请求之外才查; 发信可用在开头问过了, 不再问 —— 两样都会让这条路比发码的那条多花时间
		if a.noticeEnabled(messages.NoticeExistingAccount) {
			a.notifyLater(ctx, owner.UserID, messages.Message{Notice: messages.NoticeExistingAccount, Locale: a.locale(ctx)}, a.verifiedEmail)
		}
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
	// Device 设备上存着的那段凭据 (见 DeviceCredentials)
	Device DeviceCredentials
}

// Registered 注册的结果: 新账号, 与一个可以直接用来登录的 Step (有待办时是 StepNeedAction; 账号建好之后才失败时为 nil)。
type Registered struct {
	UserID account.UserID
	Step   *Step
}

// Complete 完成自助注册。
//
// 顺序: 准入 (在一切之前: 被拒的请求不碰存储, 也读不出「用户名已存在」) → 只看输入的口令规则 (长度、常用口令表、非法字符、
// 与这次提交的用户名或邮箱相同; 被拒时不碰码) → 来源维度已处于退避中 → throttled → 泄露检查 (被拒时同样不碰码; 被限的来源触发
// 不了外部查询) → 验码 (不消费; 码不对计进来源维度) → 用户名已占 → username_taken
// (码没认领, 改个名再试) → 哈希 → 认领码 (并发拿同一个码只有一方走得下去: 邮箱列没有唯一约束的
// 表里也只建一个号) → 建号 (撞唯一约束 → username_taken / email_taken; 码已作废, 从头注册) → 写口令 → 事件。
//
// 账号建好之后才失败的, 错误之外也交回编号 (Registered.UserID, Step 为 nil); Registered 为 nil = 账号没有建出来。有两种:
//   - 应用把新账号记成待审核 (停用着): account_disabled —— 注册成了, 按编号去等管理员放行;
//   - 某一步存储失败。写口令失败的见下。
//
// 建号成功而写口令失败时返回 lookup_unavailable: 账号已在、没有口令、邮箱已验证。本人自己补不上口令 (找回只给有口令的账号,
// 再注册一次只会收到「已有账号」的通知), 由管理员用 Admin.IssueSetupCode 发设定码。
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
	if err := a.precheckNewPassword(req.Password, username, email); err != nil {
		return nil, err
	}
	gate, err := a.openSourceGate(ctx, string(messages.PurposeRegister))
	if err != nil {
		return nil, err
	}
	advice, err := a.checkBreach(ctx, "", req.Password)
	if err != nil {
		return nil, err
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeRegister, email, req.Code)
	if err != nil {
		return nil, gate.failed(ctx, err)
	}
	if err := gate.settle(ctx, true); err != nil {
		return nil, err
	}
	if err := a.usernameFree(ctx, req.Username, ""); err != nil {
		return nil, err
	}
	hash, err := a.hashPassword(ctx, "", req.Password)
	if err != nil {
		return nil, err
	}
	// 同样做到一半不能停: 账号建好了、口令没写进去的, 占着用户名与邮箱, 又不能自助找回
	ctx, cancel := settling(ctx)
	defer cancel()
	if err := a.claimCode(ctx, a.codes, proof, ""); err != nil {
		return nil, err
	}
	userID, err := a.createLocal(ctx, NewLocalUser{
		Username: username, Email: email, EmailVerified: true, Name: req.Name, AppData: req.AppData,
	})
	if err != nil {
		return nil, err
	}
	out := &Registered{UserID: userID}
	now := a.now()
	if err := a.saveFirstPassword(ctx, userID, PasswordRecord{Hash: hash, ChangedAt: now}); err != nil {
		return out, err
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountRegistered, UserID: userID, Method: string(MethodPassword)})
	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil {
		return out, wrapError(CodeLookupUnavailable, "账号已建好, 但读回失败 (让本人去登录)", err)
	}
	if !user.Usable() {
		return out, newError(CodeAccountDisabled, "账号已建好, 但应用把它算成不可用")
	}
	out.Step, err = a.completeSignIn(ctx, passedSignIn{user: user, factors: []flow.Factor{factorOf(MethodPassword, now)}, passwordHash: hash, advice: advice, device: req.Device})
	return out, err
}

// usernameFree 用户名还没被占 (空 = 不要用户名): 提交的写法与规范写法各查一遍 (存量的表里可以有没规范化过的, 只查规范写法会
// 建出一个只差大小写的账号)。属于 self 的不算 (改用户名时是本人的编号; 建号时为空)。已占 → username_taken (用户名本来就公开)。
func (a *Accounts) usernameFree(ctx context.Context, submitted string, self account.UserID) error {
	if submitted == "" {
		return nil
	}
	for _, form := range lookupForms(Identifier{Kind: IdentifierUsername, Value: submitted}) {
		owner, taken, err := a.cfg.Identifiers.FindByIdentifier(ctx, form)
		if err != nil {
			return wrapError(CodeLookupUnavailable, "查询用户名失败", err)
		}
		if taken && owner.UserID != self {
			return newError(CodeUsernameTaken, "用户名已被占用")
		}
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

// SetupAcceptance 凭设定码设口令 (邀请、管理员发起的重置都走这里)。
type SetupAcceptance struct {
	// Identifier 账号的登录名 (用户名或邮箱, 原文; 管理员转交设定码时一并告诉本人, 发信时信里写着收件地址)
	Identifier string
	Code       string
	Password   string
	// Device 设备上存着的那段凭据 (见 DeviceCredentials)
	Device DeviceCredentials
}

// findSetupAccount 凭设定码设口令时按登录名找人: 先按约定找 (没验证过的邮箱不算); 登录名是邮箱、且 IdentifierStore 能按
// 没验证的邮箱找人时, 另按没验证的邮箱找一次 (恰好一个才算; 两次查找总是都做, 调用次数不随账号在不在而变)。
// 找不到时 userID 为空 (不是错误)。
func (a *Accounts) findSetupAccount(ctx context.Context, identifier string) (userID account.UserID, viaUnverified bool, err error) {
	forms := a.policy.loginForms(identifier)
	owner, found, err := a.findByForms(ctx, forms)
	if err != nil {
		return "", false, err
	}
	finder, ok := a.cfg.Identifiers.(UnverifiedEmailFinder)
	if !ok || forms[0].Kind != IdentifierEmail {
		if found {
			return owner.UserID, false, nil
		}
		return "", false, nil
	}
	candidates, err := finder.FindUsersByUnverifiedEmail(ctx, forms[0].Value)
	switch {
	case err != nil:
		return "", false, wrapError(CodeLookupUnavailable, "按邮箱找人失败", err)
	case found:
		return owner.UserID, false, nil
	case len(candidates) == 1:
		return candidates[0], true, nil
	}
	return "", false, nil
}

// sameAddress 两个邮箱地址规范化之后相同。
func sameAddress(a, b string) bool {
	na, err1 := normalizeEmail(a)
	nb, err2 := normalizeEmail(b)
	return err1 == nil && err2 == nil && na == nb
}

// AcceptSetup 凭设定码设口令, 设完可以直接登录。不论注册方式 (管理员发起的重置在「关闭注册」时也要能用)。
//
// 顺序: 只看输入的口令规则 (长度、常用口令表、非法字符、与提交的登录名相同; 被拒时不碰码, 也不碰任何存储) → 来源维度已处于
// 退避中 → throttled → 泄露检查 (被拒时同样不碰码) → 按登录名找人 (找不到时拿一个不存在的主体照样查一次码: 与码不对同一个回答,
// 存储调用也一样多; 邀请发到了还没验证的邮箱时也按那个地址找得到, 见 findSetupAccount) → 验码 (不消费; 码不对计进
// 来源维度) → 账号可用吗 → 发码之后口令换过吗 (换过 → 与码不对同一个回答, 什么都不写) → 新口令与账号的标识相同 → 认领码 → 写口令 →
// 吊销这个账号的全部会话并推进纪元 (原来的口令就此失效) → 清零账号维度的登录计数 → 通知。码是发信送到某个地址的,
// 那个地址仍是账号的邮箱而还没验证时, 设口令之前把它记成已验证。
func (r *RegistrationFlows) AcceptSetup(ctx context.Context, req SetupAcceptance) (*Step, error) {
	a := r.a
	if a.setupCodes == nil || a.hasher == nil {
		return nil, configErr("凭设定码设口令要 Codes 与 Passwords")
	}
	invalid := newError(CodeInvalidCode, "码无效或已过期")
	if req.Identifier == "" {
		return nil, invalid
	}
	if err := a.precheckNewPassword(req.Password, req.Identifier); err != nil {
		return nil, err
	}
	gate, err := a.openSourceGate(ctx, string(messages.PurposeSetupPassword))
	if err != nil {
		return nil, err
	}
	advice, err := a.checkBreach(ctx, "", req.Password)
	if err != nil {
		return nil, err
	}
	userID, viaUnverified, err := a.findSetupAccount(ctx, req.Identifier)
	if err != nil {
		return nil, err
	}
	subject := noAccountSubject(req.Identifier)
	if userID != "" {
		subject = string(userID)
	}
	proof, err := a.verifyCode(ctx, a.setupCodes, messages.PurposeSetupPassword, subject, req.Code)
	if err != nil {
		return nil, gate.failed(ctx, err)
	}
	reason, mark, sentTo := parseSetupPayload(proof.Payload)
	if viaUnverified && (reason != SetupInvite || !sameAddress(sentTo, req.Identifier)) {
		// 按没验证过的邮箱找到的人, 只认发到这个地址的邀请
		return nil, gate.failed(ctx, invalid)
	}
	if err := gate.settle(ctx, true); err != nil {
		return nil, err
	}
	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	return a.resetPassword(ctx, user, req.Password, req.Identifier, codeReset{
		kind: resetBySetupCode, issuedFor: mark, verifyAddress: sentTo, advice: advice, device: req.Device,
		claim: func(ctx context.Context) error { return a.claimCode(ctx, a.setupCodes, proof, userID) },
	})
}
