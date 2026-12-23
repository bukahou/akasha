package localaccount

import (
	"context"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
)

// emit 发一个事件 (同步, 在调用方的 ctx 里; 观察者 panic 由 audit.Notify 拦下)。
func (a *Accounts) emit(ctx context.Context, e audit.Event) {
	if e.Time.IsZero() {
		e.Time = a.now().UTC()
	}
	audit.Notify(ctx, a.cfg.Logger, a.cfg.Events, e)
}

// maxAttemptedRunes 事件里登录名原文的上限: 不可信输入, 截短后才进日志。
const maxAttemptedRunes = 64

// attemptedName 截到 64 个字符 (不切坏 UTF-8)。
func attemptedName(s string) string {
	if utf8.RuneCountInString(s) <= maxAttemptedRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxAttemptedRunes {
			return s[:i]
		}
		n++
	}
	return s
}

// publicDimension 计数维度 → 对外的「哪一维被限」。
func publicDimension(d attempts.Dimension) Dimension {
	switch d {
	case attempts.DimAccount:
		return DimensionAccount
	case attempts.DimSource, attempts.DimSendSource:
		return DimensionSource
	case attempts.DimSendGlobal:
		return DimensionGlobal
	default:
		return DimensionAddress
	}
}

// emitLoginDegraded 登录计数这一次没有完全生效的留痕: 来源认不出、某一维的计数存储出错。
func (a *Accounts) emitLoginDegraded(ctx context.Context, userID account.UserID, source string, skipped bool, storeErrs map[attempts.Dimension]error) {
	if skipped {
		a.emit(ctx, audit.Event{Kind: audit.LoginIPSourceUnavailable, UserID: userID})
	}
	for dim, err := range storeErrs {
		kind := audit.LoginAccountStoreUnavailable
		if dim == attempts.DimSource {
			kind = audit.LoginIPStoreUnavailable
		}
		a.emit(ctx, audit.Event{Kind: kind, UserID: userID, Source: source, Dimension: string(publicDimension(dim)), Detail: err.Error()})
	}
}

// emitSendDegraded 发码限量这一次没有完全生效的留痕。
func (a *Accounts) emitSendDegraded(ctx context.Context, d attempts.SendDecision) {
	if d.SourceSkipped {
		a.emit(ctx, audit.Event{Kind: audit.VerificationIPUnavailable})
	}
	for dim, err := range d.StoreErrs {
		a.emit(ctx, audit.Event{Kind: audit.VerificationThrottleUnavailable, Dimension: string(publicDimension(dim)), Detail: err.Error()})
	}
}
