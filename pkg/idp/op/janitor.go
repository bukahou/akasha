package op

import (
	"context"
	"log/slog"
	"time"
)

// # 为什么需要清理
//
// auth_codes 与 refresh_tokens 只增不减: 每次登录写一行 code, 每次刷新写一行
// refresh。它们的生命周期分别是 60 秒和 (一条链) 90 天, 过期之后再无用途, 但没人删。
// 表会一直长, 索引跟着变大, 备份也跟着变大。
//
// # 用过的 refresh 为什么留到整条链结束
//
// 认重放靠的是用过的那一行还在。只留到它自己过期, 对方偷到之后一直在续、本人隔了一个多月才再来,
// 那一行已经没了: 只当成"无效", 不作废整组, 也没有告警, 对方接着用到链的总寿命结束。
//
// # 保留期为什么不是零
//
// 刚过期的行是排查失败登录时最有用的东西 ("这个 code 是什么时候签的、给谁的")。
// 立刻删掉等于把现场一起清了。所以过期之后还留一段, 只清理确实没人会再看的。
//
// # pairwise_subs 为什么不清理
//
// 它是 /userinfo 的反查表, 与 token 的生命周期无关 —— 删掉等于让老用户的
// userinfo 永久失效。这张表的增长是按【用户 × client】而非按次数, 量级完全不同。
const (
	// AuthCodeRetention code 过期后再保留多久。TTL 只有 60 秒, 一小时足够排查。
	AuthCodeRetention = time.Hour
	// RefreshRetention 一条 refresh 链的总寿命结束后再保留多久 (没有起始时刻的旧记录: 它自己过期后)。
	// 已撤销的行有审计价值 (它记录了一次重放检测), 但那件事发生时已经打了
	// Warn 日志, 行本身留 7 天足够回溯。
	RefreshRetention = 7 * 24 * time.Hour
	// janitorInterval 清理间隔。这不是一个需要及时的任务, 一小时一次即可。
	janitorInterval = time.Hour
	// purgeTimeout 一轮清理最多做多久。没有它, 数据库连接卡住 (不断开、也不回话) 时清理会一直停在那一条语句上,
	// 之后的每一轮都不再跑, 也没有日志。没删完的下一轮接着删。提交事务那一步不看 ctx, 要靠驱动的读时限 (见 sqlstore 的包说明)
	purgeTimeout = 10 * time.Minute
)

// Janitor 定期清理过期的一次性凭证。
//
// 多副本部署时每个副本都会跑它 —— 这是安全的: DELETE 是幂等的, 谁先跑到
// 谁删掉, 后到的拿到 0 行。为此引入选主机制不值得。
type Janitor struct {
	repo               ExpiredPurger
	refreshMaxLifetime time.Duration
	logger             *slog.Logger
}

// PurgeCutoffs 清理的截止时刻: 早于它的删, 等于的不删。
type PurgeCutoffs struct {
	// CodesExpired 授权码: 按过期时刻
	CodesExpired time.Time
	// RefreshFamiliesStarted 有起始时刻 (FamilyStartedAt) 的 refresh: 按这条链第一次签发的时刻, 不看它自己过期没有
	RefreshFamiliesStarted time.Time
	// UndatedRefreshesExpired 没有起始时刻的旧 refresh: 按它自己的过期时刻
	UndatedRefreshesExpired time.Time
}

// ExpiredPurger 清理的存储: 按 before 删掉授权码与 refresh, 返回两类各删了多少条。截止时刻由清理任务按保留期
// 算好传入; 实现方只按它删, 不另算。pairwise 映射与同意记录不在清理之列。
//
// 过期的行可能很多: 分批删 (每批不超过一两千行、各自提交), 中途出错时返回已删的条数与错误, 重跑接着删。
// 一条不限量的 DELETE 会锁住全部过期的行与它们之间的间隔, 期间写同一张表的登录与续期都等着, 还会互相死锁。
type ExpiredPurger interface {
	PurgeExpired(ctx context.Context, before PurgeCutoffs) (codes, refreshes int64, err error)
}

// NewJanitor refreshMaxLifetime 是一条 refresh 链的总寿命 (TTLConfig.RefreshMaxLifetime); opts 目前只有 WithLogger。
func NewJanitor(repo ExpiredPurger, refreshMaxLifetime time.Duration, opts ...Option) *Janitor {
	return &Janitor{repo: repo, refreshMaxLifetime: refreshMaxLifetime, logger: collectOptions(opts).logger}
}

// cutoffs 到 now 为止该删到哪里。
func (j *Janitor) cutoffs(now time.Time) PurgeCutoffs {
	return PurgeCutoffs{
		CodesExpired:            now.Add(-AuthCodeRetention),
		RefreshFamiliesStarted:  now.Add(-j.refreshMaxLifetime - RefreshRetention),
		UndatedRefreshesExpired: now.Add(-RefreshRetention),
	}
}

// Run 阻塞运行直到 ctx 取消。启动时先跑一次, 之后按间隔重复。
//
// 启动即跑一次是有意的: 进程重启比一小时频繁得多的话, 只靠 ticker 永远轮不到。
func (j *Janitor) Run(ctx context.Context) {
	j.purgeOnce(ctx)

	ticker := time.NewTicker(janitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			j.log().InfoContext(ctx, "过期数据清理已停止")
			return
		case <-ticker.C:
			j.purgeOnce(ctx)
		}
	}
}

func (j *Janitor) purgeOnce(ctx context.Context) {
	purging, cancel := context.WithTimeout(ctx, purgeTimeout)
	defer cancel()
	codes, refreshes, err := j.repo.PurgeExpired(purging, j.cutoffs(time.Now()))
	if err != nil {
		// 清理失败不影响任何在线功能, 记下来等下一轮即可 —— 绝不能因此退出
		j.log().ErrorContext(ctx, "清理过期数据失败", "err", err)
		return
	}
	if codes > 0 || refreshes > 0 {
		j.log().InfoContext(ctx, "清理过期数据", "auth_codes", codes, "refresh_tokens", refreshes)
	}
}
