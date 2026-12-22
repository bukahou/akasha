package localaccount

import (
	"context"
	"errors"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// RecoveryStart 申请找回: 按这个地址找到有口令的账号, 码发到【账号存着的】已验证的邮箱 (大小写等写法可以与这里的不同)。
// 找不到、没有已验证的邮箱时什么都不发。
type RecoveryStart struct {
	Address string
	// Challenge 页面交上来的人机验证结果
	Challenge string
	// Device 设备上存着的那段凭据 (见 DeviceCredentials)
	Device DeviceCredentials
}

// Start 申请找回。对外永远成功 (nil), 例外只有与账号无关的几种: 没配发信或此刻不可用 (在任何查找之前判断)、
// 人机验证没过、发码被限 (按地址与来源计数, 对不存在的地址同样计)。
//
// 找回只给已经有口令的账号: 还没设过口令的 (管理员建的、本人还没凭设定码设)、口令被管理员去掉的 (SetupRequest.RevokeNow)、
// 口令记录是认不出的值 (占位串) 的都不发, 由管理员用 Admin.IssueSetupCode 发设定码。所以找回只能换掉一个口令,
// 不能给账号添上一个口令。
//
// 码只寄到账号存着的地址, 不寄到提交的写法那里: 应用的表按忽略大小写、忽略重音的规则找人时, 一个形近的邮箱 (别人的信箱)
// 也找得到这个账号。配了 Config.RecoveryLink 时同一封信里另放一个链接, 与码任用其一。
//
// 「地址不是任何账号的已验证邮箱」「账号停用」「账号没有口令」「存储故障」都返回 nil: 请求路径上只做一次按地址的查找,
// 签发与投递 (以及只在找到时才做的检查) 都在请求之外, 响应与耗时都不泄露这个地址有没有账号。存储故障发事件留痕。
//
// 带着形状对的设备凭据时, 查找提到发码限量之前 (要先知道是谁才认得出凭据), 同样只查一次; 凭据有效的, 名额与码都是这台设备
// 单独一份 (见 recovery_device.go; 同一个账号的几台设备另有一份每天的合计), 无效的与没带一样。
func (r *RecoveryFlows) Start(ctx context.Context, req RecoveryStart) error {
	a := r.a
	if a.codes == nil || a.hasher == nil {
		return configErr("找回要 Codes 与 Passwords")
	}
	if err := a.deliveryReady(ctx); err != nil {
		return err
	}
	if err := a.checkChallenge(ctx, ChallengeRecover, req.Challenge, a.source(ctx), !a.policy.Challenge.SkipRecover); err != nil {
		return err
	}
	address, err := normalizeEmail(req.Address)
	if err != nil {
		return nil
	}
	var userID account.UserID
	var findErr error
	var known device.Credential
	var onKnownDevice bool
	lookedUp := a.plausibleDevice(req.Device)
	if lookedUp {
		if userID, findErr = a.recoveryOwner(ctx, address); findErr == nil {
			known, onKnownDevice, findErr = a.loadKnownDevice(ctx, req.Device, userID)
		}
	}
	if onKnownDevice {
		err = a.allowSendOnDevice(ctx, messages.PurposeRecoverPassword, known, userID)
	} else {
		err = a.allowSend(ctx, messages.PurposeRecoverPassword, address)
	}
	if err != nil {
		return err
	}
	if !lookedUp {
		userID, findErr = a.recoveryOwner(ctx, address)
	}
	if findErr != nil {
		a.emit(ctx, audit.Event{Kind: audit.VerificationSendFailed, Reason: string(messages.PurposeRecoverPassword), Detail: findErr.Error()})
		return nil
	}
	if userID == "" {
		return nil
	}
	slot := func(stored string) recoverySlot { return accountSlot(userID, stored) }
	if onKnownDevice {
		slot = func(stored string) recoverySlot { return deviceSlot(known, stored) }
	}
	a.mailRecovery(ctx, userID, slot)
	return nil
}

// recoverable 这个账号能找回时返回此刻那份口令的指纹 (记进找回码): 账号可用, 而且已经有口令 (认得出的哈希; 参数过大、
// 凭它登录不了的也算)。不能找回时为空串。在请求之外调: 只在找到账号时才做的读取不能放在请求路径上。
func (a *Accounts) recoverable(ctx context.Context, userID account.UserID) (string, error) {
	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil || !user.Usable() {
		return "", err
	}
	return a.currentPasswordMark(ctx, userID)
}

// recoveryPayload 找回码里记着的: 发码时那份口令的指纹, 与发往的地址 (见 recoverySlot)。两样都不含空白。
func recoveryPayload(mark, address string) string { return mark + " " + address }

// parseRecoveryPayload 只有一个地址、没有指纹的是 gokit localauth 签的码 (换过来时还在途的): 指纹为空, 不按它判。
func parseRecoveryPayload(p string) (mark, address string) {
	mark, address, marked := strings.Cut(p, " ")
	if !marked {
		return "", p
	}
	return mark, address
}

// RecoveryCompletion 完成找回。
type RecoveryCompletion struct {
	// Address 申请找回时填的地址, 或收到码的那个地址: 只用来找人
	Address string
	Code    string
	// Link 信里链接带着的随机串: 给了就只凭它 (Address 与 Code 不看)
	Link        RecoveryLinkToken
	NewPassword string
	// Device 设备上存着的那段凭据 (见 DeviceCredentials)。申请时带了有效凭据的, 完成时也要带: 6 位码记在那台设备上
	Device DeviceCredentials
}

// Complete 验码 (或凭链接, 见 completeByLink) 并设新口令, 设完直接登录 (以后开了第二因素的账号在这里还要过第二因素)。
//
// 顺序: 只看输入的口令规则 (长度、常用口令表、非法字符、与提交的地址相同; 被拒时不碰码, 也不碰任何存储) → 来源维度已处于
// 退避中 → throttled → 泄露检查 (被拒时同样不碰码) → 按地址找人、列出它的标识 (找不到、没有已验证的邮箱时拿一个不存在的主体照样查一次码:
// 与码不对同一个回答, 存储调用也一样多) → 验码 (不消费; 码不对计进来源维度) → 码发往的地址仍是这个账号此刻存着的
// 已验证邮箱 (申请与完成之间地址被换了 → 拒绝) → 账号可用吗 → 账号此刻的口令仍是发码时的那一份吗 (发码之后换过、或被管理员
// 去掉了 → 与码不对同一个回答, 什么都不写: 口令一换, 之前发的找回码都作废) → 新口令与账号的标识相同 → 认领码 →
// 写口令 (上面读到的那一份仍在才写) → 吊销全部会话并推进纪元 → 清零这个账号在账号维度上的登录计数 (被锁的人找回之后马上能用新口令登录; 来源维度不清) → 通知 (不可关)。
//
// 带着形状对的设备凭据时, 按地址找人提到来源维度之前 (同样只找一次); 凭据有效的不看、不计来源维度, 核对的是这台设备自己的那张码
// (见 slotOnDevice), 无效的与没带一样。
func (r *RecoveryFlows) Complete(ctx context.Context, req RecoveryCompletion) (*Step, error) {
	a := r.a
	if a.codes == nil || a.hasher == nil {
		return nil, configErr("找回要 Codes 与 Passwords")
	}
	if req.Link != "" {
		return r.completeByLink(ctx, req)
	}
	invalid := newError(CodeInvalidCode, "码无效或已过期")
	address, err := normalizeEmail(req.Address)
	if err != nil {
		return nil, invalid
	}
	if err := a.precheckNewPassword(req.NewPassword, address); err != nil {
		return nil, err
	}
	var target recoveryTarget
	var known device.Credential
	var onKnownDevice bool
	lookedUp := a.plausibleDevice(req.Device)
	if lookedUp {
		if target, err = a.findRecoveryTarget(ctx, address); err != nil {
			return nil, err
		}
		if known, onKnownDevice, err = a.loadKnownDevice(ctx, req.Device, target.userID); err != nil {
			return nil, err
		}
	}
	var gate *sourceGate // nil = 不看来源维度
	if !onKnownDevice {
		if gate, err = a.openSourceGate(ctx, string(messages.PurposeRecoverPassword)); err != nil {
			return nil, err
		}
	}
	advice, err := a.checkBreach(ctx, "", req.NewPassword)
	if err != nil {
		return nil, err
	}
	if !lookedUp {
		if target, err = a.findRecoveryTarget(ctx, address); err != nil {
			return nil, err
		}
	}
	slot := accountSlot(target.userID, target.stored)
	switch {
	case target.userID == "":
		slot.subject = noAccountSubject(address)
	case onKnownDevice:
		if slot, err = a.slotOnDevice(ctx, known, target); err != nil {
			return nil, err
		}
	}
	proof, err := a.verifyCode(ctx, a.codes, messages.PurposeRecoverPassword, slot.subject, req.Code)
	if err != nil {
		return nil, gate.failed(ctx, err)
	}
	if err := gate.settle(ctx, true); err != nil {
		return nil, err
	}
	userID := target.userID
	mark, sentTo := parseRecoveryPayload(proof.Payload)
	if sentTo != slot.sentTo {
		a.emit(ctx, audit.Event{Kind: audit.RecoveryAddressChanged, UserID: userID})
		return nil, invalid
	}
	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	return a.resetPassword(ctx, user, req.NewPassword, req.Address, codeReset{
		kind: resetByRecovery, issuedFor: mark, advice: advice, device: req.Device,
		claim: func(ctx context.Context) error { return a.claimCode(ctx, a.codes, proof, userID) },
	})
}

// markEmailVerified 凭发到 address 的码设口令: address 仍是账号的邮箱而还没验证时记成已验证 (码证明了拿得到这个地址)。
// address 为空、或已不是账号的邮箱时什么都不做。
func (a *Accounts) markEmailVerified(ctx context.Context, userID account.UserID, ids []IdentifierInfo, address string) error {
	if address == "" {
		return nil
	}
	for _, id := range ids {
		if id.Kind == IdentifierEmail && id.Value == address && !id.Verified {
			return a.saveVerifiedEmail(ctx, userID, address)
		}
	}
	return nil
}

// resetKind 凭码重设口令的两条路。
type resetKind int

const (
	resetByRecovery resetKind = iota + 1
	resetBySetupCode
)

// codeReset 凭的是哪一种码, 与它自己的条件。
type codeReset struct {
	kind resetKind
	// issuedFor 发码时那份口令的指纹, 见 superseded
	issuedFor string
	// verifyAddress 设口令时一并记成已验证的地址 (只有发到邮箱的设定码有)
	verifyAddress string
	// advice 核对码之前那次泄露检查的结论
	advice *PasswordAdvice
	// device 这次请求带来的设备凭据
	device DeviceCredentials
	// claim 认领码 (一次性消费)
	claim func(ctx context.Context) error
}

// purpose 码的用途 (事件的 Reason)。
func (c codeReset) purpose() messages.Purpose {
	if c.kind == resetByRecovery {
		return messages.PurposeRecoverPassword
	}
	return messages.PurposeSetupPassword
}

// superseded 发码之后账号的口令变过、这个码已作废。current 是此刻那份口令的指纹 (空 = 此刻没有口令)。
//   - 找回码: 此刻要有口令, 而且就是发码时的那一份。码里没记指纹的 (gokit 签的) 只看有没有口令
//   - 设定码: 此刻没有口令时可以设 (邀请、旧口令已被管理员去掉); 有口令时要就是发码时的那一份
//
// 本模块去掉口令只有两处: RevokeNow 先换成新码, 注销删掉码。应用自己去掉口令时要一并删掉待用的码 (见 PasswordStore):
// 只看此刻有没有口令, 认不出这个设定码在去掉之前就已经作废过。
func (c codeReset) superseded(current string) bool {
	if c.kind == resetByRecovery {
		return current == "" || c.issuedFor != "" && c.issuedFor != current
	}
	return current != "" && c.issuedFor != current
}

// resetPassword 凭码 (找回码、设定码) 设新口令, 两条路共用: 发码之后口令换过的码已作废 (superseded →
// invalid_code, 什么都不写) → 新口令与账号的标识相同 → 拒绝 (别的规则与泄露检查在核对码之前过了) → 认领码 (认领不到 →
// invalid_code, 什么都不写) → (verifyAddress 不为空时) 把那个地址记成已验证 → 写入 (比对之后口令又换了 →
// invalid_code, 不写) →
// 吊销这个账号的全部会话并推进纪元 → 清零账号维度的登录计数 (这个账号的各个标识与这次提交的原文; 来源维度不清) →
// 事件与通知 → 直接登录 (找回记为邮箱验证码; 设定码记为口令, 与注册相同)。
func (a *Accounts) resetPassword(ctx context.Context, user *account.User, plain, submitted string, by codeReset) (*Step, error) {
	ids, err := a.listIdentifiers(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	current := passwordMark(rec.Hash)
	stale := func() error {
		return a.staleCredential(ctx, user.ID, string(by.purpose()), newError(CodeInvalidCode, "码无效或已过期"))
	}
	if by.superseded(current) {
		return nil, stale()
	}
	if err := a.precheckNewPassword(plain, identifierValues(ids)...); err != nil {
		return nil, err
	}
	hash, err := a.hashPassword(ctx, user.ID, plain)
	if err != nil {
		return nil, err
	}
	ctx, cancel := settling(ctx)
	defer cancel()
	if err := by.claim(ctx); err != nil {
		return nil, err
	}
	if err := a.markEmailVerified(ctx, user.ID, ids, by.verifyAddress); err != nil {
		return nil, err
	}
	at := a.now()
	if err := a.savePassword(ctx, user.ID, rec, PasswordRecord{Hash: hash, ChangedAt: at}); err != nil {
		if errors.Is(err, errPasswordMoved) {
			return nil, stale()
		}
		return nil, err
	}
	revoked, _ := a.kickSessions(ctx, user.ID, "")
	a.resetAccountCounters(ctx, user.ID, ids, submitted)

	method := MethodEmailCode
	if by.kind == resetByRecovery {
		a.emit(ctx, audit.Event{Kind: audit.PasswordReset, UserID: user.ID, Method: string(MethodEmailCode), Count: revoked})
		a.notifyUser(ctx, user.ID, messages.NoticeRecoveryCompleted, a.locale(ctx))
	} else {
		method = MethodPassword
		a.emit(ctx, audit.Event{Kind: audit.SetupCodeAccepted, UserID: user.ID, Count: revoked})
		notice, kindEvent := messages.NoticePasswordSet, audit.PasswordInitialized
		if current != "" {
			notice, kindEvent = messages.NoticePasswordChanged, audit.PasswordReset
		}
		a.emit(ctx, audit.Event{Kind: kindEvent, UserID: user.ID})
		a.notifyUser(ctx, user.ID, notice, a.locale(ctx))
	}
	return a.completeSignIn(ctx, passedSignIn{user: user, factors: []flow.Factor{factorOf(method, at)}, passwordHash: hash, advice: by.advice, device: by.device})
}
