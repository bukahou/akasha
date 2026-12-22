package localaccount

import (
	"context"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/audit"
)

// ChallengeAction 人机验证用在哪个动作上 (字符串值稳定)。
type ChallengeAction string

const (
	ChallengeRegister ChallengeAction = "register"
	ChallengeSendCode ChallengeAction = "send_code"
	ChallengeRecover  ChallengeAction = "recover"
	ChallengeSignIn   ChallengeAction = "sign_in"
)

// ChallengeRequest 一次人机验证。
type ChallengeRequest struct {
	Action ChallengeAction
	// Token 页面交上来的人机验证结果
	Token string
	// Source 请求来源
	Source string
}

// ErrChallengeUnavailable 人机验证服务不可用。ChallengeVerifier 返回包着它的错误时按策略放行或拒绝
// (默认放行并发降级事件); 返回别的错误一律算没通过。
var ErrChallengeUnavailable = errors.New("人机验证服务不可用")

// ChallengeVerifier 人机验证 (可选)。返回 nil = 通过。
type ChallengeVerifier interface {
	VerifyChallenge(ctx context.Context, req ChallengeRequest) error
}

// checkChallenge 人机验证 (没配 ChallengeVerifier、或这次不要求时什么都不做)。没通过 → challenge_failed;
// 服务不可用 → 默认放行并发降级事件, 策略要求时拒绝。在任何账号查找之前调: 结论与账号无关。
func (a *Accounts) checkChallenge(ctx context.Context, action ChallengeAction, token, source string, required bool) error {
	if a.cfg.Challenge == nil || !required {
		return nil
	}
	err := a.cfg.Challenge.VerifyChallenge(ctx, ChallengeRequest{Action: action, Token: token, Source: source})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrChallengeUnavailable):
		a.emit(ctx, audit.Event{Kind: audit.ChallengeUnavailable, Reason: string(action), Source: source, Detail: err.Error()})
		if a.policy.Challenge.RejectWhenUnavailable {
			return wrapError(CodeChallengeFailed, "人机验证服务不可用", err)
		}
		return nil
	default:
		a.emit(ctx, audit.Event{Kind: audit.ChallengeFailed, Reason: string(action), Source: source})
		return wrapError(CodeChallengeFailed, "人机验证没有通过", err)
	}
}

// signInChallengeRequired 登录要不要人机验证: 默认只在来源维度此刻还剩的计数过半之后要 (不打扰正常用户)。
func (a *Accounts) signInChallengeRequired(ctx context.Context, source string) bool {
	if a.cfg.Challenge == nil {
		return false
	}
	switch a.policy.Challenge.SignIn {
	case ChallengeSignInAlways:
		return true
	case ChallengeSignInNever:
		return false
	}
	half, err := a.login.SourceCountAtLeastHalf(ctx, a.cfg.LoginCounters, source, a.now())
	return err == nil && half
}

// source 这次请求的来源 (没配 SourceKey 时为空串: 来源维度跳过)。
func (a *Accounts) source(ctx context.Context) string {
	if a.cfg.SourceKey == nil {
		return ""
	}
	return a.cfg.SourceKey(ctx)
}
