package localaccount

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// 过期数据的清理: 每个存储接口都有 Purge (幂等, 多副本同时跑无害)。RunMaintenance 定时调它们;
// 有自己定时任务的应用也可以只调 PurgeExpired, 或直接调各存储的 Purge。

// 保留期: 过期之后再留多久 (刚过期的行是排查时最有用的现场)。
const (
	// codeRetention 码过期之后
	codeRetention = 24 * time.Hour
	// sessionRetention 会话过期之后 (吊销的行留到这时, 期间拿旧令牌来的仍认得出是谁的)
	sessionRetention = 7 * 24 * time.Hour
	// extraRetention 计数与纪元在它们还起作用的最长时间之外再留的
	extraRetention = 24 * time.Hour
	// maintenanceInterval 清理的间隔
	maintenanceInterval = time.Hour
)

// PurgeReport 一轮清理各删了多少条。
type PurgeReport struct {
	Counters, Codes, Flows, Sessions, Epochs int64
}

// counterRetention 计数的起点 (衰减从哪一刻起算; 不衰减的是最近一次计数) 过了多久才清: 比它还起作用的最长窗口 (退避从
// 封顶衰减完、码的累计失败窗口、发码的各个窗口) 再长 1 天 —— 清早了, 正在退避的计数会被清零。
func (a *Accounts) counterRetention() time.Duration {
	p := a.policy
	rules := loginRulesOf(p.Login)
	longest := time.Duration(max(rules.Account.Ceiling, rules.Source.Ceiling)) * p.Login.DecayInterval
	for _, d := range []time.Duration{p.Codes.FailureWindow, p.Send.PerAddress.Window, p.Send.PerAddressDaily.Window,
		p.Send.PerAccountOnDevicesDaily.Window, p.Send.PerSource.Window, p.Send.Global.Window} {
		longest = max(longest, d)
	}
	return longest + extraRetention
}

// epochRetention 纪元要留多久: 一条会话最长活这么久 (建立得比全站纪元早的会话要靠它续不了期), access 令牌更短。
func (a *Accounts) epochRetention() time.Duration {
	return a.policy.Sessions.MaxLifetime + extraRetention
}

// checkRetention 靠过期删数据的存储 (实现了 CounterRetentionLimit、EpochRetentionLimit 的) 留得够不够久。
func (a *Accounts) checkRetention() error {
	for _, c := range []CounterStore{a.cfg.LoginCounters, a.cfg.sendCounters()} {
		if l, ok := c.(CounterRetentionLimit); ok && l.CounterRetention() < a.counterRetention() {
			return configErr("计数存储的过期 (%s) 短于策略要的保留期 (%s): 锁会提前解开 (调长存储的过期, 如 redisstore.WithCounterTTL)",
				l.CounterRetention(), a.counterRetention())
		}
	}
	if l, ok := a.cfg.Epochs.(EpochRetentionLimit); ok && l.EpochRetention() < a.epochRetention() {
		return configErr("吊销纪元存储的过期 (%s) 短于会话总时长 + 1 天 (%s): 被吊销的令牌会复活 (调长存储的过期, 如 redisstore.WithEpochTTL)",
			l.EpochRetention(), a.epochRetention())
	}
	return nil
}

// PurgeExpired 清一轮: 配了的每个存储各调一次 Purge。某一个失败不影响别的, 错误合并返回。
func (a *Accounts) PurgeExpired(ctx context.Context) (PurgeReport, error) {
	now := a.now()
	var r PurgeReport
	var errs []error
	purge := func(name string, dst *int64, f func(context.Context, time.Time) (int64, error), before time.Time) {
		n, err := f(ctx, before)
		*dst += n
		if err != nil {
			errs = append(errs, fmt.Errorf("清理%s: %w", name, err))
		}
	}
	counterBefore := now.Add(-a.counterRetention())
	for _, c := range []CounterStore{a.cfg.LoginCounters, a.cfg.SendCounters} {
		if c != nil {
			purge("计数", &r.Counters, c.PurgeCounters, counterBefore)
		}
	}
	for _, c := range []CodeStore{a.cfg.Codes, a.cfg.LongCodes} {
		if c != nil {
			purge("码", &r.Codes, c.PurgeCodes, now.Add(-codeRetention))
		}
	}
	if a.cfg.Flows != nil {
		purge("流程", &r.Flows, a.cfg.Flows.PurgeFlows, now)
	}
	if a.cfg.Sessions != nil {
		purge("会话", &r.Sessions, a.cfg.Sessions.PurgeSessions, now.Add(-sessionRetention))
	}
	if a.cfg.Epochs != nil {
		purge("纪元", &r.Epochs, a.cfg.Epochs.PurgeEpochs, now.Add(-a.epochRetention()))
	}
	return r, errors.Join(errs...)
}

// RunMaintenance 阻塞到 ctx 取消, 启动时清一轮、之后每小时一轮。失败只写日志 (清理失败不影响任何在线功能,
// 等下一轮), ctx 取消时返回 nil。
func (a *Accounts) RunMaintenance(ctx context.Context) error {
	round := func() {
		r, err := a.PurgeExpired(ctx)
		if err != nil && ctx.Err() == nil {
			a.logger().WarnContext(ctx, "本地账号: 清理过期数据失败", "event", "localaccount.purge_failed", "err", err)
			return
		}
		a.logger().DebugContext(ctx, "本地账号: 清理过期数据", "counters", r.Counters, "codes", r.Codes, "flows", r.Flows, "sessions", r.Sessions, "epochs", r.Epochs)
	}
	round()
	ticker := time.NewTicker(maintenanceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			round()
		}
	}
}
