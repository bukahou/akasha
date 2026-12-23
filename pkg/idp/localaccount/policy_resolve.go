package localaccount

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/breach"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// DefaultPolicy 全部默认值 (出处见各字段)。
func DefaultPolicy() Policy {
	p, err := Policy{}.resolve()
	if err != nil {
		panic("localaccount: 默认策略不合法: " + err.Error()) // 默认值是写死的, 走到这里是库的缺陷
	}
	return p
}

// PasswordOnlyPolicy 只用口令 (没有第二因素) 的预设: 口令最短 15 (NIST 对单因素口令的要求), 其余同默认 —— 也就是
// 用用户名登录、用户名必填: 改成只用邮箱登录时, 除了 Identifiers 还要把 UsernameRequired 关掉, 否则注册照样要用户名。
func PasswordOnlyPolicy() Policy {
	p := DefaultPolicy()
	p.Password.MinLength = 15
	return p
}

// minPasswordLength 口令最短长度的下限 (OWASP ASVS 一级)。
const minPasswordLength = 8

var errPolicy = errors.New("策略不合法")

func policyErr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errPolicy}, args...)...)
}

// resolve 填上默认值并检查。
func (p Policy) resolve() (Policy, error) {
	if p.Identifiers == nil {
		p.Identifiers = []IdentifierKind{IdentifierUsername}
		p.UsernameRequired = true
	}
	for _, k := range p.Identifiers {
		if k != IdentifierUsername && k != IdentifierEmail {
			return p, policyErr("不认识的标识种类 %q", k)
		}
	}
	if len(p.Identifiers) == 0 {
		return p, policyErr("至少允许一种标识登录")
	}
	if slices.Equal(p.Identifiers, []IdentifierKind{IdentifierUsername}) && !p.UsernameRequired {
		return p, policyErr("只用用户名登录时用户名必须必填, 否则建出来的账号登录不了")
	}
	switch p.Registration {
	case RegistrationClosed, RegistrationOpen, RegistrationInviteOnly, RegistrationAdminOnly:
	default:
		return p, policyErr("不认识的注册方式 %q", p.Registration)
	}
	switch p.SecondFactor {
	case SecondFactorOptional, SecondFactorOff, SecondFactorRequired:
	default:
		return p, policyErr("不认识的第二因素策略 %q", p.SecondFactor)
	}

	u := &p.Username
	u.MinLength = orInt(u.MinLength, 3)
	u.MaxLength = orInt(u.MaxLength, 32)
	if u.MinLength < 1 || u.MaxLength < u.MinLength || u.MaxLength > 128 {
		return p, policyErr("用户名长度 %d–%d 不合法", u.MinLength, u.MaxLength)
	}

	pw := &p.Password
	pw.MinLength = orInt(pw.MinLength, minPasswordLength)
	pw.MaxLength = orInt(pw.MaxLength, 128)
	if pw.MinLength < minPasswordLength {
		return p, policyErr("口令最短长度不得低于 %d", minPasswordLength)
	}
	if pw.MaxLength < pw.MinLength || pw.MaxLength > 1024 {
		return p, policyErr("口令最长长度 %d 不合法", pw.MaxLength)
	}
	if pw.Breach == nil {
		pw.Breach = breach.Noop()
	}
	if pw.Argon2Memory == 0 {
		pw.Argon2Memory = 19 * 1024
	}
	if pw.Argon2Time == 0 {
		pw.Argon2Time = 2
	}
	if pw.Argon2Threads == 0 {
		pw.Argon2Threads = 1
	}
	pw.LegacyBcryptCost = orInt(pw.LegacyBcryptCost, 10)
	pw.HashConcurrency = orInt(pw.HashConcurrency, runtime.GOMAXPROCS(0))
	pw.HashQueueTimeout = orDur(pw.HashQueueTimeout, 5*time.Second)

	l := &p.Login
	l.Threshold = orInt(l.Threshold, 10)
	l.Ceiling = orInt(l.Ceiling, 20)
	l.DecayInterval = orDur(l.DecayInterval, 5*time.Minute)
	l.SourceThreshold = orInt(l.SourceThreshold, 50)
	if l.SourceDimension != SourceDimensionOn && l.SourceDimension != SourceDimensionOff {
		return p, policyErr("不认识的来源维度设置 %q", l.SourceDimension)
	}

	s := &p.Send
	s.PerAddress = orWindow(s.PerAddress, SendWindow{Limit: 3, Window: 10 * time.Minute, Cooldown: 60 * time.Second})
	s.PerAddressDaily = orWindow(s.PerAddressDaily, SendWindow{Limit: 10, Window: 24 * time.Hour})
	s.PerAccountOnDevicesDaily = orWindow(s.PerAccountOnDevicesDaily, SendWindow{Limit: 20, Window: 24 * time.Hour})
	s.PerSource = orWindow(s.PerSource, SendWindow{Limit: 20, Window: time.Hour})
	s.Global = orWindow(s.Global, SendWindow{Limit: 1000, Window: time.Hour})

	c := &p.Codes
	c.TTL = orDur(c.TTL, 10*time.Minute)
	c.MaxAttempts = orInt(c.MaxAttempts, 5)
	c.FailureLimit = orInt(c.FailureLimit, 10)
	c.FailureWindow = orDur(c.FailureWindow, 24*time.Hour)
	c.SetupTTL = orDur(c.SetupTTL, 24*time.Hour)
	if c.SetupMaxAttempts < 0 {
		return p, policyErr("Codes.SetupMaxAttempts 不得为负")
	}

	f := &p.Flows
	f.TTL = orDur(f.TTL, 10*time.Minute)
	f.MaxFailures = orInt(f.MaxFailures, 5)

	ss := &p.Sessions
	ss.RefreshTTL = orDur(ss.RefreshTTL, 30*24*time.Hour)
	ss.MaxLifetime = orDur(ss.MaxLifetime, 90*24*time.Hour)
	if ss.MaxLifetime < ss.RefreshTTL {
		return p, policyErr("会话总时长上限不得短于 refresh 的有效期")
	}

	switch p.Challenge.SignIn {
	case ChallengeSignInAfterSourceHalf, ChallengeSignInAlways, ChallengeSignInNever:
	default:
		return p, policyErr("不认识的登录人机验证设置 %q", p.Challenge.SignIn)
	}
	for _, n := range p.Notify.Off {
		if !slices.Contains(messages.AllNotices(), n) {
			return p, policyErr("不认识的通知种类 %q", n)
		}
		if NoticeMandatory(n) {
			return p, policyErr("通知 %q 不可关", n)
		}
	}

	p.ReauthWindow = orDur(p.ReauthWindow, 10*time.Minute)
	p.SendTimeout = orDur(p.SendTimeout, 30*time.Second)
	p.SendConcurrency = orInt(p.SendConcurrency, 64)

	for name, d := range map[string]time.Duration{
		"Login.DecayInterval": l.DecayInterval, "Codes.TTL": c.TTL, "Codes.FailureWindow": c.FailureWindow,
		"Codes.SetupTTL": c.SetupTTL, "Flows.TTL": f.TTL, "Sessions.RefreshTTL": ss.RefreshTTL,
		"ReauthWindow": p.ReauthWindow, "SendTimeout": p.SendTimeout, "Password.HashQueueTimeout": pw.HashQueueTimeout,
	} {
		if d <= 0 {
			return p, policyErr("%s 必须为正", name)
		}
	}
	if ss.IdleTimeout < 0 {
		return p, policyErr("会话的闲置上限不得为负")
	}
	if err := refreshreuse.CheckGrace(ss.RefreshReuseGrace); err != nil {
		return p, policyErr("Sessions.RefreshReuseGrace: %v", err)
	}
	for name, n := range map[string]int{
		"Login.Threshold": l.Threshold, "Login.SourceThreshold": l.SourceThreshold, "Codes.MaxAttempts": c.MaxAttempts, "Codes.FailureLimit": c.FailureLimit,
		"Flows.MaxFailures":        f.MaxFailures,
		"Password.HashConcurrency": pw.HashConcurrency, "SendConcurrency": p.SendConcurrency,
	} {
		if n <= 0 {
			return p, policyErr("%s 必须为正", name)
		}
	}
	return p, nil
}

func orInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func orDur(v, def time.Duration) time.Duration {
	if v == 0 {
		return def
	}
	return v
}

func orWindow(w, def SendWindow) SendWindow {
	if w == (SendWindow{}) {
		return def
	}
	return w
}
