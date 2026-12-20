package localaccount

import (
	"context"
	"time"
)

// Admit 准入判定 (本地注册的第一步也是它): 用法 ① 的应用在自己的上游首次建号处调它, 与本地注册用同一份准入。
// 拒绝 → admission_denied (原因在错误链里)。
func (a *Accounts) Admit(ctx context.Context, req AdmitRequest) error {
	if err := a.cfg.Admission.Admit(ctx, req); err != nil {
		return wrapError(CodeAdmissionDenied, "准入拒绝", err)
	}
	return nil
}

// ThrottleRules 登录失败计数的规则 (给页面说「连续错几次会被暂时锁定、最长锁多久」)。
type ThrottleRules struct {
	// Threshold 连续失败到这么多次即处于退避中 (账号维度)
	Threshold int
	// SourceThreshold 同一来源的失败合计到这么多次, 这个来源的登录一律被限 (来源维度开着时)
	SourceThreshold int
	// Ceiling 计数的封顶 (决定最长锁多久)
	Ceiling int
	// DecayInterval 每过这么久计数减一
	DecayInterval time.Duration
	// MaxLockout 最长锁多久 (持续失败、计数到了封顶之后)
	MaxLockout time.Duration
	// CorrectPasswordBypassesLockout 退避期间口令对照样放行 (默认 false: 一律拒绝)
	CorrectPasswordBypassesLockout bool
	// SourceDimension 来源维度开着 (一个来源撞很多账号时也会被限)
	SourceDimension bool
}

// ThrottleRules 生效的登录失败计数规则。
func (a *Accounts) ThrottleRules() ThrottleRules {
	l := a.policy.Login
	return ThrottleRules{
		Threshold: l.Threshold, SourceThreshold: l.SourceThreshold, Ceiling: l.Ceiling, DecayInterval: l.DecayInterval,
		MaxLockout:                     time.Duration(l.Ceiling-l.Threshold+1) * l.DecayInterval,
		CorrectPasswordBypassesLockout: l.CorrectPasswordBypassesLockout,
		SourceDimension:                l.SourceDimension != SourceDimensionOff,
	}
}
