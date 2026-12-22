package localaccount

import (
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/verification"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// Accounts 本地账号模块的门面: 一个入口, 按职责分组。管理面 (Admin) 不做权限检查, 「谁能调」是应用的事。
//
// 各组的方法随功能分批加入; 没有配置的整块 (Sessions) 为 nil。
type Accounts struct {
	// SignIn 登录
	SignIn *SignInFlows
	// StepUp 近期认证、提升保证等级
	StepUp *StepUpFlows
	// Registration 自助注册、接受邀请与设定码
	Registration *RegistrationFlows
	// Recovery 找回
	Recovery *RecoveryFlows
	// Password 改口令
	Password *PasswordSettings
	// Identifiers 改邮箱、改用户名、改资料
	Identifiers *IdentifierSettings
	// Methods 列出登录方式
	Methods *SignInMethods
	// Sessions 库管的会话 (可选; 没给 Config.Sessions 时为 nil)
	Sessions *SessionService
	// Deletion 自助注销、清本地数据
	Deletion *AccountDeletion
	// Admin 管理面
	Admin *AdminOperations

	cfg     Config
	policy  Policy
	now     func() time.Time
	catalog *messages.Catalog
	// inflight 在请求之外进行中的投递 (WaitDeliveries 等它们做完)
	inflight inflight
	// sendSlots 投递的名额 (容量 = Policy.SendConcurrency)
	sendSlots chan struct{}

	hasher     *passwordhash.Hasher
	login      attempts.LoginRules
	send       attempts.SendLimits
	codes      *verification.Codes
	setupCodes *verification.Codes
	// links 找回链接里的随机串 (与设定码同一个存储: 有效期长)
	links *verification.Codes
	flows *flow.Machine
	// devices 登录过的设备凭据的密钥 (没给 Keys.Devices 时关着)
	devices device.Keys
}

// 门面的各组。

type (
	SignInFlows        struct{ a *Accounts }
	StepUpFlows        struct{ a *Accounts }
	RegistrationFlows  struct{ a *Accounts }
	RecoveryFlows      struct{ a *Accounts }
	PasswordSettings   struct{ a *Accounts }
	IdentifierSettings struct{ a *Accounts }
	SignInMethods      struct{ a *Accounts }
	SessionService     struct{ a *Accounts }
	AccountDeletion    struct{ a *Accounts }
	AdminOperations    struct{ a *Accounts }
)

// NewAccounts 构造。只核对开了的功能要的东西都给了、策略合法; 不访问网络、不读写存储
// (所以能在启动阶段构造, 启动时建第一个管理员就是之后调一次 Admin.Bootstrap)。
// 会生成口令校验用的假哈希 (一次 argon2id 与一次 bcrypt 的计算)。
func NewAccounts(cfg Config) (*Accounts, error) {
	p, err := cfg.Policy.resolve()
	if err != nil {
		return nil, wrapError(CodeMisconfigured, "策略不合法", err)
	}
	if err := cfg.validate(p); err != nil {
		return nil, err
	}
	if cfg.Admission == nil {
		cfg.Admission = AdmitAll()
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	a := &Accounts{cfg: cfg, policy: p, now: now, sendSlots: make(chan struct{}, p.SendConcurrency)}
	a.devices = device.Keys{Current: cfg.Keys.Devices.Current, Previous: cfg.Keys.Devices.Previous}
	if err := a.checkRetention(); err != nil {
		return nil, err
	}
	// 保留期按存储自己报的核对过了 (要看原来的类型), 之后经限长的一层用
	a.cfg.LoginCounters, a.cfg.SendCounters = boundCounters(cfg.LoginCounters), boundCounters(cfg.SendCounters)

	if cfg.Passwords != nil {
		if a.hasher, err = newHasher(p.Password); err != nil {
			return nil, err
		}
		a.login = loginRulesOf(p.Login)
		if err := a.login.Validate(); err != nil {
			return nil, wrapError(CodeMisconfigured, "登录失败计数的参数不合法", err)
		}
	}
	if cfg.Codes != nil {
		if a.send, err = sendLimitsOf(p.Send); err != nil {
			return nil, err
		}
		counter := codeFailureCounter{store: a.cfg.sendCounters(), window: p.Codes.FailureWindow}
		a.codes, err = verification.NewCodes(verification.Options{
			Store: cfg.Codes, Current: cfg.Keys.Codes.Current, Previous: cfg.Keys.Codes.Previous,
			Format: verification.FormatDigits, TTL: p.Codes.TTL, MaxAttempts: p.Codes.MaxAttempts,
			Failures: counter, FailureLimit: p.Codes.FailureLimit, Now: now,
		})
		if err != nil {
			return nil, wrapError(CodeMisconfigured, "验证码的参数不合法", err)
		}
		a.setupCodes, err = verification.NewCodes(verification.Options{
			Store: cfg.longCodes(), Current: cfg.Keys.Codes.Current, Previous: cfg.Keys.Codes.Previous,
			Format: verification.FormatSetup, TTL: p.Codes.SetupTTL, MaxAttempts: p.Codes.SetupMaxAttempts, Now: now,
		})
		if err != nil {
			return nil, wrapError(CodeMisconfigured, "设定码的参数不合法", err)
		}
		a.links, err = verification.NewCodes(verification.Options{
			Store: cfg.longCodes(), Current: cfg.Keys.Codes.Current, Previous: cfg.Keys.Codes.Previous,
			Format: verification.FormatLink, TTL: recoveryLinkTTL, Now: now,
		})
		if err != nil {
			return nil, wrapError(CodeMisconfigured, "找回链接的参数不合法", err)
		}
	}
	if cfg.Messages != nil {
		if a.catalog, err = catalogFor(cfg); err != nil {
			return nil, err
		}
	}
	if cfg.Flows != nil {
		if a.flows, err = flow.NewMachine(cfg.Flows, p.Flows.TTL, p.Flows.MaxFailures, now); err != nil {
			return nil, wrapError(CodeMisconfigured, "流程的参数不合法", err)
		}
	}

	a.SignIn, a.StepUp = &SignInFlows{a}, &StepUpFlows{a}
	a.Registration, a.Recovery = &RegistrationFlows{a}, &RecoveryFlows{a}
	a.Password, a.Identifiers, a.Methods = &PasswordSettings{a}, &IdentifierSettings{a}, &SignInMethods{a}
	a.Deletion, a.Admin = &AccountDeletion{a}, &AdminOperations{a}
	if cfg.Sessions != nil {
		a.Sessions = &SessionService{a}
	}
	a.logStartup()
	return a, nil
}

func newHasher(p PasswordPolicy) (*passwordhash.Hasher, error) {
	legacy := p.LegacyBcryptCost
	if legacy < 0 {
		legacy = 0
	}
	h, err := passwordhash.NewHasher(passwordhash.Params{
		Memory: p.Argon2Memory, Time: p.Argon2Time, Threads: p.Argon2Threads,
		LegacyBcryptCost: legacy, Concurrency: p.HashConcurrency, QueueTimeout: p.HashQueueTimeout,
	})
	if err != nil {
		return nil, wrapError(CodeMisconfigured, "口令哈希的参数不合法", err)
	}
	return h, nil
}

// loginRulesOf 策略 → 规则层的登录计数。来源维度的封顶比它的门槛高出的部分与账号维度相同, 两维最长都锁
// (Ceiling − Threshold + 1) × DecayInterval。
func loginRulesOf(l LoginPolicy) attempts.LoginRules {
	return attempts.LoginRules{
		Account: attempts.Backoff{Threshold: l.Threshold, Ceiling: l.Ceiling, DecayInterval: l.DecayInterval},
		Source: attempts.Backoff{
			Threshold: l.SourceThreshold, Ceiling: l.SourceThreshold + (l.Ceiling - l.Threshold), DecayInterval: l.DecayInterval,
		},
		SourceOff:                    l.SourceDimension == SourceDimensionOff,
		LockoutBlocksCorrectPassword: !l.CorrectPasswordBypassesLockout,
	}
}

// sendLimitsOf 策略里的窗口 → 规则层的限量 (Limit 为负 = 不生效)。
func sendLimitsOf(s SendPolicy) (attempts.SendLimits, error) {
	conv := func(w SendWindow) attempts.Window {
		if w.Limit < 0 {
			return attempts.Window{}
		}
		return attempts.Window{Limit: w.Limit, Window: w.Window, Cooldown: w.Cooldown}
	}
	l := attempts.SendLimits{PerAddress: conv(s.PerAddress), PerAddressDaily: conv(s.PerAddressDaily),
		PerAccountDaily: conv(s.PerAccountOnDevicesDaily), PerSource: conv(s.PerSource), Global: conv(s.Global)}
	if err := l.Validate(); err != nil {
		return l, wrapError(CodeMisconfigured, "发码限量的参数不合法", err)
	}
	return l, nil
}

func (a *Accounts) logger() *slog.Logger {
	if a.cfg.Logger != nil {
		return a.cfg.Logger
	}
	return slog.Default()
}

// logStartup 启动日志: 写明降级了的配置与没有启用的检查, 让它们在部署时就看得见。
func (a *Accounts) logStartup() {
	l := a.logger()
	if a.cfg.SourceKey == nil && a.policy.Login.SourceDimension != SourceDimensionOff {
		l.Warn("本地账号: 没有配置请求来源 (SourceKey), 来源维度的计数与发码限量不会生效", "event", "localaccount.source_key_missing")
	}
	if a.cfg.Passwords != nil && !a.devices.On() {
		l.Warn("本地账号: 没有给登录过的设备的密钥 (Keys.Devices): 知道登录名的人连续输错, 就能把账号一直锁在外面", "event", "localaccount.devices_key_missing")
	}
	if a.cfg.Passwords != nil {
		l.Info("本地账号: 泄露口令检查", "event", "localaccount.breach_checker", "kind", a.policy.Password.Breach.Kind())
	}
}

// Policy 生效的策略 (默认值已填上)。
func (a *Accounts) Policy() Policy { return a.policy }
