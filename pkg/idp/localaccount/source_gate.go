package localaccount

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
)

// noAccountSubject 找不到账号时拿去查码的主体: 不会是任何用户编号 (以 NUL 开头), 查出来一定是「根本没有」。
// 找得到与找不到的人走同样的存储调用, 请求路径上的调用次数 (SQL 后端上每次是一次往返) 不随账号在不在而变。
// submitted 是提交的登录名或地址: 不同的名字用不同的主体, 占位的计次不都排在同一行上。
func noAccountSubject(submitted string) string {
	sum := sha256.Sum256([]byte(submitted))
	return "\x00no-account:" + hex.EncodeToString(sum[:8])
}

// sourceGate 凭码设口令的路径 (注册第二步、找回完成、凭设定码设口令) 的来源维度限次, 与登录共用来源维度的计数与门槛。
// 六位的码自己有按行与累计的上限, 这里挡的是「一个来源对很多地址、登录名逐个试」: 「根本没有」的码不计在任何账号头上,
// 不按来源计的话这样的试探什么都不消耗。设定码不按码限次, 只有这一道。同样先计数、后判定 (见 attempts.LoginRules)。
type sourceGate struct {
	a      *Accounts
	rules  attempts.LoginRules
	source string
	reason string
	pre    attempts.LoginPre
}

// readSourceGate 读一次来源维度 (不计数、不判)。
func (a *Accounts) readSourceGate(ctx context.Context, reason string) *sourceGate {
	g := &sourceGate{a: a, rules: a.login, source: a.source(ctx), reason: reason}
	g.rules.AccountOff = true
	g.pre = g.rules.Pre(ctx, a.cfg.LoginCounters, "", g.source, a.now())
	return g
}

// countSourceFailure 只计一次来源维度 (已处于退避中时不再计), 不据此拒绝: 猜不中的凭据用 (见 completeByLink)。
func (a *Accounts) countSourceFailure(ctx context.Context) {
	g := a.readSourceGate(ctx, "")
	res := g.rules.Settle(ctx, a.cfg.LoginCounters, g.pre, "", g.source, false, a.now())
	a.emitLoginDegraded(ctx, "", g.source, res.SourceSkipped, res.StoreErrs)
}

// openSourceGate 在任何账号查找之前: 这个来源已处于退避中 → throttled (与账号无关)。
func (a *Accounts) openSourceGate(ctx context.Context, reason string) (*sourceGate, error) {
	g := a.readSourceGate(ctx, reason)
	if g.pre.SourceBlocked {
		return nil, g.throttled(ctx, g.pre.SourceRetryAfter)
	}
	return g, nil
}

// settle 码核对完之后结算: ok = 码对。码不对时计一次、这一次之前已到门槛 → throttled; 码对时判定前再读一次,
// 到了门槛 → throttled (不认领、不写)。没被限时返回 nil。g 为 nil = 这一次不看来源维度 (带着有效的设备凭据)。
func (g *sourceGate) settle(ctx context.Context, ok bool) error {
	if g == nil {
		return nil
	}
	res := g.rules.Settle(ctx, g.a.cfg.LoginCounters, g.pre, "", g.source, ok, g.a.now())
	g.a.emitLoginDegraded(ctx, "", g.source, res.SourceSkipped, res.StoreErrs)
	if res.Verdict == attempts.VerdictThrottled {
		return g.throttled(ctx, res.RetryAfter)
	}
	return nil
}

// failed 码没过 (err 是原本的回答): invalid_code 计一次来源维度 (被限时改回 throttled); 别的错误 (存储故障) 不计, 原样交回。
func (g *sourceGate) failed(ctx context.Context, err error) error {
	if CodeOf(err) != CodeInvalidCode {
		return err
	}
	if lim := g.settle(ctx, false); lim != nil {
		return lim
	}
	return err
}

func (g *sourceGate) throttled(ctx context.Context, wait time.Duration) error {
	g.a.emit(ctx, audit.Event{Kind: audit.LoginIPBlocked, Source: g.source, Reason: g.reason, Dimension: string(DimensionSource)})
	return throttledError("这个来源失败次数过多, 暂时锁定", DimensionSource, wait)
}
