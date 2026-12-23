package audit

// 本地账号模块 (localaccount) 的事件种类。
//
// 从 gokit localauth 迁来的事件保留原名 (告警规则按名字匹配, 改名等于静默关掉那条规则); 要换语义就加新名。
// 两个旧名不再发出, 已去掉: session.password_changed (改口令改为直接吊销其它会话: 见 session.revoked、password.changed)、
// password.reissue_failed (库不替应用重签: 留下的设备由应用按 PasswordChanged.ReissueAt 重签)。
const (
	// LoginAllowed 口令登录成功
	LoginAllowed Kind = "login.allowed"
	// LoginDenied 口令登录的凭据不对 (口令错、登录名不存在; 口令对而账号停用时 Reason = account_disabled)。
	// 已登录的人再交口令 (近期认证、改口令) 不对时也是它, Reason = reverify
	LoginDenied Kind = "login.denied"
	// LoginLocked 账号维度处于退避中, 这次被限 (名字里没有 account 是历史原因, 不改; 再交口令时 Reason = reverify)
	LoginLocked Kind = "login.locked"
	// LoginIPBlocked 来源维度处于退避中, 这次被限
	LoginIPBlocked Kind = "login.ip_blocked"
	// LoginIPSourceUnavailable 认不出请求来源, 来源维度这次没有生效 (降级)
	LoginIPSourceUnavailable Kind = "login.ip_source_unavailable"
	// LoginIPStoreUnavailable 来源维度的计数存储不可用, 这次没有生效 (降级)
	LoginIPStoreUnavailable Kind = "login.ip_store_unavailable"
	// LoginAccountStoreUnavailable 账号维度的计数存储不可用, 这次没有生效 (降级)
	LoginAccountStoreUnavailable Kind = "login.account_store_unavailable"

	// SessionReplayDetected 已被换走的 refresh 又被拿来换: 该用户全部会话已吊销 (Count = 吊销条数)
	SessionReplayDetected Kind = "session.replay_detected"
	// SessionRefreshRejected 续期被拒但不是重放 (已登出、已过期、查无来历、交来的不像一张令牌)
	SessionRefreshRejected Kind = "session.refresh_rejected"
	// SessionAccountInactive 续期时账号已不可用
	SessionAccountInactive Kind = "session.account_inactive"
	// SessionRevocationCheckUnavailable 吊销纪元查不了, 已放行 (降级)
	SessionRevocationCheckUnavailable Kind = "session.revocation_check_unavailable"
	// SessionRevocationWriteFailed 吊销纪元没写进去 (已签出的令牌要等到期才失效)
	SessionRevocationWriteFailed Kind = "session.revocation_write_failed"

	// PasswordBreached 新口令出现在泄露库里 (Count = 出现次数); 正常业务, 不是安全事件
	PasswordBreached Kind = "password.breached"
	// PasswordBreachCheckUnavailable 泄露库查不了, 已放行 (降级)
	PasswordBreachCheckUnavailable Kind = "password.breach_check_unavailable"
	// PasswordChanged 用户改了口令
	PasswordChanged Kind = "password.changed"
	// PasswordInitialized 没有口令的账号设了口令 (多了一种登录方式)
	PasswordInitialized Kind = "password.initialized"
	// PasswordRevokeFailed 口令已改, 但吊销旧会话失败
	PasswordRevokeFailed Kind = "password.revoke_failed"
	// PasswordReset 凭码或设定码重设了口令 (非登录态)
	PasswordReset Kind = "password.reset"

	// VerificationThrottled 发码被限 (Dimension 是哪一维)
	VerificationThrottled Kind = "verification.throttled"
	// VerificationThrottleUnavailable 发码限量的计数存储不可用, 已放行 (降级)
	VerificationThrottleUnavailable Kind = "verification.throttle_unavailable"
	// VerificationIPUnavailable 认不出请求来源, 发码只做了地址维度 (降级)
	VerificationIPUnavailable Kind = "verification.ip_unavailable"
	// VerificationSendFailed 异步投递失败 (找回、注册的唯一失败信号: 用户那边看不到; Reason = 码的用途)
	VerificationSendFailed Kind = "verification.send_failed"
	// VerificationCodeMismatch 码不对 (已计次); 带 Detail 的是码对、但它发往的地址已不是账号现在的邮箱
	VerificationCodeMismatch Kind = "verification.code_mismatch"
	// VerificationExhausted 码试到了上限 (在线猜码的信号)
	VerificationExhausted Kind = "verification.exhausted"
	// VerificationConsumeFailed 码核对通过了但认领 (消费) 不到: 并发的另一个请求先用掉了 (拿着同一个码的有两方), 或存储出错。
	// 这次按码无效拒绝, 什么都没写 (码先认领、后写入)
	VerificationConsumeFailed Kind = "verification.consume_failed"

	// AccountRegistered 自助注册建了账号
	AccountRegistered Kind = "account.registered"
	// RecoveryAddressChanged 找回完成时, 码发往的地址已不是当前的已验证地址 (拒绝)
	RecoveryAddressChanged Kind = "recovery.address_changed"
	// RecoveryLinkInvalid 应用拼出来的找回链接不合规则, 那封信只放了验证码 (Detail 是哪里不对, 不带地址; 降级)
	RecoveryLinkInvalid Kind = "recovery.link_invalid"
	// EmailChanged 邮箱已改
	EmailChanged Kind = "email.changed"
	// EmailNotifyFailed 一封通知没投递出去 (Reason = 通知种类; 改邮箱时是没能通知旧地址)
	EmailNotifyFailed Kind = "email.notify_failed"

	// AccountCreatedByAdmin 管理员建了账号 (Actor)
	AccountCreatedByAdmin Kind = "account.created_by_admin"
	// AccountBootstrapped 启动时建了第一个管理员
	AccountBootstrapped Kind = "account.bootstrapped"
	// AccountUnlocked 管理员清零了一个账号在账号维度上的登录失败计数 (Actor; Attempted = 交来的登录名)
	AccountUnlocked Kind = "account.unlocked"
	// PasswordRemoved 去掉了口令
	PasswordRemoved Kind = "password.removed"
	// PasswordRehashed 登录成功时把存量哈希升级成了当前算法与参数
	PasswordRehashed Kind = "password.rehashed"
	// PasswordRehashFailed 升级哈希写回失败 (不挡登录, 下次登录再试)
	PasswordRehashFailed Kind = "password.rehash_failed"
	// PasswordHashBusy 同时进行的口令哈希到了上限、排队超时, 这次被限
	PasswordHashBusy Kind = "password.hash_busy"
	// PasswordLegacyCostAboveTarget 存的口令哈希比补齐的目标还重 (bcrypt 的 cost 高于 LegacyBcryptCost、argon2id 的参数
	// 高于当前): 这一行校验得比「登录名不存在」慢, 耗时标出了账号存在 (降级; Detail = 算法)。调高补齐的目标
	PasswordLegacyCostAboveTarget Kind = "password.legacy_cost_above_target"
	// PasswordStoredParamsRejected 存的 argon2id 参数超过当前的 4 倍, 按认不出的哈希处理 (这个账号用口令登录不了, 走找回)
	PasswordStoredParamsRejected Kind = "password.stored_params_rejected"
	// PasswordStaleCredentialRejected 口令换过 (或被去掉) 之后, 拿着之前的凭证来的被拒, 什么都没写。对外与凭证无效同一个回答,
	// 查「码为什么不对」靠它。Reason: recover_password (找回码)、setup_password (设定码)、sign_in_flow (停在待办上的登录)、
	// sign_in (登录核对口令的期间; 前面已有一条 login.allowed)、session_start (登录走完、建会话之前)、
	// change_password (旧口令核对通过, 写入之前被别处先换了)
	PasswordStaleCredentialRejected Kind = "password.stale_credential_rejected"
	// UsernameChanged 改了用户名
	UsernameChanged Kind = "username.changed"
	// ProfileUpdated 改了资料
	ProfileUpdated Kind = "profile.updated"
	// SessionRevoked 会话被吊销 (Reason; Count = 条数)
	SessionRevoked Kind = "session.revoked"
	// SessionsRevokedEveryone 登出了所有人 (推进了全站纪元; Count = 吊销的会话条数; Detail 不为空 = 会话没有吊销完)
	SessionsRevokedEveryone Kind = "sessions.revoked_everyone"
	// SessionReuseGrace 刚轮换掉的 refresh 在重用宽限期内又来了, 交回了同一张
	SessionReuseGrace Kind = "session.reuse_grace"
	// IdentityLinked 绑定了一个上游身份 (Provider)
	IdentityLinked Kind = "identity.linked"
	// IdentityUnlinked 解绑了一个上游身份 (Provider)
	IdentityUnlinked Kind = "identity.unlinked"
	// IdentityLinkFailed 绑定没成功 (Reason)
	IdentityLinkFailed Kind = "identity.link_failed"
	// AccountDeletionStarted 注销开始 (账号已停用)
	AccountDeletionStarted Kind = "account.deletion_started"
	// AccountDeleted 注销完成
	AccountDeleted Kind = "account.deleted"
	// AccountDeletionFailed 注销在某一步失败 (Reason = 步骤); 再调一次从头走
	AccountDeletionFailed Kind = "account.deletion_failed"
	// StoreEvicted 内存存储满了, 淘汰了条目 (Count; 不带键)
	StoreEvicted Kind = "store.evicted"
	// ChallengeFailed 人机验证没通过
	ChallengeFailed Kind = "challenge.failed"
	// ChallengeUnavailable 人机验证服务不可用 (按策略放行或拒绝; 降级)
	ChallengeUnavailable Kind = "challenge.unavailable"
	// SignInActionRequired 登录的认证已通过, 还有待办 (Reason = 待办)
	SignInActionRequired Kind = "signin.action_required"
	// StepUpCompleted 近期认证 / 提升等级完成 (Method)
	StepUpCompleted Kind = "stepup.completed"
	// FlowExhausted 一条流程上的失败次数到了上限, 已作废
	FlowExhausted Kind = "flow.exhausted"
	// SetupCodeIssued 发了设定码 (邀请或管理员发起的重置; Reason, Actor)
	SetupCodeIssued Kind = "setup_code.issued"
	// SetupCodeAccepted 凭设定码设了口令
	SetupCodeAccepted Kind = "setup_code.accepted"
	// NotifySkipped 该发的通知没发 (账号没有可通知的地址, 或没配发信; Reason = 通知种类)
	NotifySkipped Kind = "notify.skipped"

	// 第二阶段 (第二因素与 passkey) 的种类, 名字现在就定好。

	SecondFactorEnabled      Kind = "second_factor.enabled"
	SecondFactorDisabled     Kind = "second_factor.disabled"
	SecondFactorReset        Kind = "second_factor.reset"
	RecoveryCodesRegenerated Kind = "recovery_codes.regenerated"
	PasskeyAdded             Kind = "passkey.added"
	PasskeyRemoved           Kind = "passkey.removed"
)

// AllKinds 全部事件种类 (库里所有包的)。应用把事件映射成日志或告警的那段代码是这份清单的副本,
// 而副本一定会漏: 应用用它做穷举测试, 映射里还要留一个默认分支, 两道网各自独立。
func AllKinds() []Kind {
	return []Kind{
		UpstreamSignedIn, UpstreamFailed, ConsentGranted, ConsentDenied, ConsentRevoked, SessionEnded, TokenIssued,
		TokenCodeReplayDetected, TokenRefreshReplayDetected,
		BackgroundTaskPanicked,

		LoginAllowed, LoginDenied, LoginLocked, LoginIPBlocked,
		LoginIPSourceUnavailable, LoginIPStoreUnavailable, LoginAccountStoreUnavailable,
		SessionReplayDetected, SessionRefreshRejected, SessionAccountInactive,
		SessionRevocationCheckUnavailable, SessionRevocationWriteFailed,
		PasswordBreached, PasswordBreachCheckUnavailable, PasswordChanged, PasswordInitialized,
		PasswordRevokeFailed, PasswordReset,
		VerificationThrottled, VerificationThrottleUnavailable, VerificationIPUnavailable, VerificationSendFailed,
		VerificationCodeMismatch, VerificationExhausted, VerificationConsumeFailed,
		AccountRegistered, RecoveryAddressChanged, RecoveryLinkInvalid, EmailChanged, EmailNotifyFailed,

		AccountCreatedByAdmin, AccountBootstrapped, AccountUnlocked, PasswordRemoved, PasswordRehashed, PasswordRehashFailed, PasswordHashBusy,
		PasswordLegacyCostAboveTarget, PasswordStoredParamsRejected, PasswordStaleCredentialRejected,
		UsernameChanged, ProfileUpdated, SessionRevoked, SessionsRevokedEveryone, SessionReuseGrace,
		IdentityLinked, IdentityUnlinked, IdentityLinkFailed,
		AccountDeletionStarted, AccountDeleted, AccountDeletionFailed,
		StoreEvicted, ChallengeFailed, ChallengeUnavailable,
		SignInActionRequired, StepUpCompleted, FlowExhausted, SetupCodeIssued, SetupCodeAccepted, NotifySkipped,

		SecondFactorEnabled, SecondFactorDisabled, SecondFactorReset, RecoveryCodesRegenerated, PasskeyAdded, PasskeyRemoved,
	}
}

// Degraded 这个事件是否表示「某道防护此刻没有生效」(fail-open 放行、少算了一维; 后台任务被拦下的 panic:
// 清理过期凭证、刷新公钥集这些任务在重启之前没在跑, 宿主实现的状态也不可知)。
// 站点在这些状态下看起来完全正常, 唯一的症状就是这些事件, 所以应用要对它们告警。
// 防护正在生效的事件 (被限、重放已吊销) 不算。
func (k Kind) Degraded() bool {
	switch k {
	case BackgroundTaskPanicked,
		LoginIPSourceUnavailable, LoginIPStoreUnavailable, LoginAccountStoreUnavailable,
		SessionRevocationCheckUnavailable, SessionRevocationWriteFailed,
		PasswordBreachCheckUnavailable, PasswordLegacyCostAboveTarget,
		VerificationThrottleUnavailable, VerificationIPUnavailable, RecoveryLinkInvalid,
		ChallengeUnavailable:
		return true
	}
	return false
}
