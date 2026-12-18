package keys

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
)

// NewPublicKeySource 按模式建在用公钥集的来源 (三种来源只在这里分派; 模式另一处差别是
// 登记失败怎么办, 见 KeySetSource.trustsDatabase)。
//
// registry 是公钥登记簿 (数据库为准与比对模式从它读); mounted 是挂载的公钥集 (见 MountedKeySet):
// 挂载模式直接用它, 比对模式拿它与数据库比。logger 为 nil 时用 slog.Default()。
func NewPublicKeySource(mode KeySetSource, registry KeyRegistry, mounted []PublicKey, logger *slog.Logger) PublicKeySource {
	if logger == nil {
		logger = slog.Default()
	}
	switch mode {
	case SourceMounted:
		return mountedKeySource{keys: slices.Clone(mounted)}
	case SourceCompare:
		return &comparingKeySource{
			database: newDatabaseKeySource(registry, logger),
			mounted:  slices.Clone(mounted),
			logger:   logger,
			now:      time.Now,
		}
	default:
		return newDatabaseKeySource(registry, logger)
	}
}

// repeatedLogReminder 同样的告警内容不变时, 隔多久再记一次 (后台每次刷新都会重新判断,
// 不去重的话一个问题一天记几千行)。
const repeatedLogReminder = time.Hour

// repeatGate 告警去重: 内容变了就记; 内容不变时每隔 repeatedLogReminder 再记一次。
type repeatGate struct {
	last     string
	loggedAt time.Time
	logged   bool
}

func (g *repeatGate) due(content string, now time.Time) bool {
	if g.logged && content == g.last && now.Sub(g.loggedAt) < repeatedLogReminder {
		return false
	}
	g.last, g.loggedAt, g.logged = content, now, true
	return true
}

// databaseKeySource 以公钥登记簿 (signing_keys 表) 里未停用的登记为准。坏行跳过并留痕 (ReadActivePublicKeys)。
type databaseKeySource struct {
	registry KeyRegistry
	logger   *slog.Logger
	now      func() time.Time

	mu      sync.Mutex
	invalid repeatGate
}

func newDatabaseKeySource(registry KeyRegistry, logger *slog.Logger) *databaseKeySource {
	return &databaseKeySource{registry: registry, logger: logger, now: time.Now}
}

func (d *databaseKeySource) LoadActivePublicKeys(ctx context.Context) ([]PublicKey, error) {
	valid, invalid, err := ReadActivePublicKeys(ctx, d.registry)
	if err != nil {
		return nil, err
	}
	d.reportInvalid(ctx, invalid)
	return valid, nil
}

func (d *databaseKeySource) reportInvalid(ctx context.Context, invalid []InvalidKeyRow) {
	var content strings.Builder
	for _, row := range invalid {
		content.WriteString(row.Kid + "\x00" + row.Reason.Error() + "\x00")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(invalid) == 0 {
		d.invalid = repeatGate{} // 恢复正常后, 再出现坏行时立刻记
		return
	}
	if !d.invalid.due(content.String(), d.now()) {
		return
	}
	for _, row := range invalid {
		d.logger.ErrorContext(ctx, "signing_keys 里有在用的行用不了, 已跳过", "event", eventKeySetInvalidRow,
			"kid", row.Kid, "reason", row.Reason.Error())
	}
}

// mountedKeySource 挂载的公钥集: 随部署固定, 不查库。
type mountedKeySource struct {
	keys []PublicKey
}

func (m mountedKeySource) LoadActivePublicKeys(context.Context) ([]PublicKey, error) {
	return slices.Clone(m.keys), nil
}

// comparingKeySource 以数据库为准, 每次载入都与挂载的公钥集比对, 不一致只记告警日志。
// 用于从"数据库为准"切到"挂载为准"之前的过渡: 不拦启动、不改行为。
type comparingKeySource struct {
	database PublicKeySource
	mounted  []PublicKey
	logger   *slog.Logger
	now      func() time.Time

	mu       sync.Mutex
	mismatch repeatGate
	compared bool // 比对过至少一次
	matched  bool // 上一次比对的结论
}

func (c *comparingKeySource) LoadActivePublicKeys(ctx context.Context) ([]PublicKey, error) {
	list, err := c.database.LoadActivePublicKeys(ctx)
	if err != nil {
		return nil, err
	}
	c.report(ctx, DiffKeySets(c.mounted, list))
	return list, nil
}

// report 一致: 第一次比对与从不一致恢复时记一条 Info。不一致: 每次内容变化记一条 Warn,
// 内容不变时按 repeatedLogReminder 重复提醒。
func (c *comparingKeySource) report(ctx context.Context, d KeySetDiff) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d.Consistent() {
		if !c.compared || !c.matched {
			c.logger.InfoContext(ctx, "挂载的公钥集与数据库里在用的一致", "event", eventKeySetMatch,
				"kids", d.DatabaseKids, "same_order", d.SameOrder)
		}
		c.compared, c.matched = true, true
		c.mismatch = repeatGate{}
		return
	}
	c.compared, c.matched = true, false
	content := strings.Join(d.OnlyInDatabase, ",") + "|" + strings.Join(d.OnlyInMounted, ",")
	if !c.mismatch.due(content, c.now()) {
		return
	}
	c.logger.WarnContext(ctx, "挂载的公钥集与数据库里在用的不一致 (仍以数据库为准)", "event", eventKeySetMismatch,
		"only_in_database", d.OnlyInDatabase, "only_in_mounted", d.OnlyInMounted,
		"mounted_kids", d.MountedKids, "database_kids", d.DatabaseKids)
}

// KeySetDiff 挂载的公钥集与数据库里在用的之间的差别 (按 kid; kid 由公钥内容算出,
// 数据库里 kid 与公钥对不上的行在读取时已被剔除, 所以 kid 相同即公钥相同)。
type KeySetDiff struct {
	MountedKids    []string // 挂载的, 按 /jwks 的顺序
	DatabaseKids   []string // 数据库里在用且可用的, 按 /jwks 的顺序
	OnlyInDatabase []string // 数据库里在用、挂载的没有
	OnlyInMounted  []string // 挂载的有、数据库里没有 (或已停用)
	// SameOrder 两边的 kid 序列完全相同: 从数据库为准切到挂载为准时 /jwks 逐字节不变
	SameOrder bool
}

// Consistent 两边是同一组公钥 (不论顺序)。
func (d KeySetDiff) Consistent() bool {
	return len(d.OnlyInDatabase) == 0 && len(d.OnlyInMounted) == 0
}

// DiffKeySets 比较挂载的公钥集与数据库里在用的。比对模式与 public-keys diff 子命令共用。
func DiffKeySets(mounted, database []PublicKey) KeySetDiff {
	d := KeySetDiff{MountedKids: kidsOf(mounted), DatabaseKids: kidsOf(database)}
	d.OnlyInDatabase = missingFrom(d.DatabaseKids, d.MountedKids)
	d.OnlyInMounted = missingFrom(d.MountedKids, d.DatabaseKids)
	d.SameOrder = slices.Equal(d.MountedKids, d.DatabaseKids)
	return d
}

func kidsOf(list []PublicKey) []string {
	kids := make([]string, 0, len(list))
	for _, k := range list {
		kids = append(kids, k.Kid)
	}
	return kids
}

// missingFrom from 里有、other 里没有的, 保持 from 的顺序。
func missingFrom(from, other []string) []string {
	var out []string
	for _, kid := range from {
		if !slices.Contains(other, kid) {
			out = append(out, kid)
		}
	}
	return out
}
