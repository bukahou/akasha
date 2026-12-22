package redisstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Store 本地账号模块短期状态的 Redis 实现: 一个类型实现流程状态、计数、码、会话、纪元五个接口。
type Store struct {
	c           redis.UniversalClient
	prefix      string
	epochPrefix string
	counterTTL  time.Duration
	epochTTL    time.Duration
	now         func() time.Time
}

var (
	_ localaccount.FlowStore    = (*Store)(nil)
	_ localaccount.CounterStore = (*Store)(nil)
	_ localaccount.CodeStore    = (*Store)(nil)
	_ localaccount.SessionStore = (*Store)(nil)
	_ localaccount.EpochStore   = (*Store)(nil)

	_ localaccount.CounterRetentionLimit = (*Store)(nil)
	_ localaccount.EpochRetentionLimit   = (*Store)(nil)
)

// 默认值。
const (
	// DefaultPrefix 除纪元以外所有键的前缀
	DefaultPrefix = "idp:la:"
	// DefaultCounterTTL 计数键的过期 (每次计数刷新): 与门面默认策略下计数的保留期相同 (最长的窗口 24 小时 + 1 天)
	DefaultCounterTTL = 48 * time.Hour
	// DefaultEpochTTL 纪元键的过期 (每次推进刷新): 会话的默认总时长 90 天 + 1 天
	DefaultEpochTTL = 91 * 24 * time.Hour
	// codeRetention、sessionRetention 码、会话过期之后再留多久 (与门面清理的保留期相同)
	codeRetention    = 24 * time.Hour
	sessionRetention = 7 * 24 * time.Hour
)

// Option 构造的可选项。
type Option func(*Store)

// WithPrefix 除纪元以外所有键的前缀 (默认 DefaultPrefix)。几个应用共用一个 Redis 时各用各的前缀。
func WithPrefix(p string) Option { return func(s *Store) { s.prefix = p } }

// WithEpochPrefix 纪元键的前缀 (默认 前缀 + "epoch:")。纪元的键是 <前缀><用户编号>, 值是 Unix 秒的十进制串:
// 与先前的吊销纪元存储同一个格式, 沿用原来的前缀即可接着用已有的纪元。只验令牌的进程与签发的进程要用同一个前缀。
//
// 这个前缀之下只能有纪元: 清理会扫它下面的全部键。至少 4 个字节、以分隔符 (字母数字以外的字符, 如 ":") 结尾, 否则构造报错 ——
// "app" 会连 "apple:…" 一起扫到。同一个 Redis 里还有别的应用时, 用只属于纪元的一段 ("app:revoke:"), 不要用整个应用的前缀。
func WithEpochPrefix(p string) Option { return func(s *Store) { s.epochPrefix = p } }

// WithCounterTTL 计数键的过期 (默认 DefaultCounterTTL)。要不短于门面的计数保留期 (最长的退避、发码与码累计失败窗口
// 再加 1 天): 键先过期, 正在退避的计数就清零了。短了 localaccount.NewAccounts 报 misconfigured (启动即失败)。
func WithCounterTTL(d time.Duration) Option { return func(s *Store) { s.counterTTL = d } }

// WithEpochTTL 纪元键的过期 (默认 DefaultEpochTTL)。要不短于会话的总时长 + 1 天: 纪元先过期, 本该失效的令牌就复活了。
// 短了 localaccount.NewAccounts 报 misconfigured。
func WithEpochTTL(d time.Duration) Option { return func(s *Store) { s.epochTTL = d } }

// CounterRetention 计数在最近一次计数之后留多久 (WithCounterTTL): localaccount.NewAccounts 核对它不短于策略要的保留期。
func (s *Store) CounterRetention() time.Duration { return s.counterTTL }

// EpochRetention 纪元留多久 (WithEpochTTL): localaccount.NewAccounts 核对它不短于会话总时长 + 1 天。
func (s *Store) EpochRetention() time.Duration { return s.epochTTL }

// WithClock 换时钟 (测试用): 流程的过期、会话的有效按它算。键在 Redis 里的过期仍按 Redis 自己的时间。
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// 各类键在前缀之后的那一段 (会话的键都带 {s}: 在集群里落在同一个槽, 一个脚本里能改几把键)。
const (
	kindFlow    = "f:"
	kindCounter = "c:"
	kindCode    = "k:"
	kindSession = "{s}"
)

// NewStore c 是应用建好的客户端 (单实例、哨兵或集群)。不做 I/O: 连不连得上由应用在启动时自己 Ping。
// 要 Redis 7 起 (用到 GETDEL、EXPIRETIME)。
func NewStore(c redis.UniversalClient, opts ...Option) (*Store, error) {
	if c == nil {
		return nil, errors.New("redisstore: 客户端为 nil")
	}
	s := &Store{c: c, prefix: DefaultPrefix, counterTTL: DefaultCounterTTL, epochTTL: DefaultEpochTTL, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	if s.epochPrefix == "" {
		s.epochPrefix = s.prefix + "epoch:"
	}
	switch {
	case s.prefix == "":
		return nil, errors.New("redisstore: 前缀不能为空 (会与别的键混在一起)")
	case strings.ContainsAny(s.prefix, "{}"):
		return nil, errors.New("redisstore: 前缀里不能有 { 或 } (会话的键靠 {s} 落在集群的同一个槽)")
	case !dedicatedPrefix(s.epochPrefix):
		return nil, fmt.Errorf("redisstore: 纪元的前缀 %q 太短, 会盖住别的键: 至少 %d 个字节、以分隔符 (如 \":\") 结尾", s.epochPrefix, minEpochPrefixBytes)
	case s.counterTTL <= 0 || s.epochTTL <= 0:
		return nil, errors.New("redisstore: 计数与纪元的过期必须为正")
	}
	for _, k := range []string{kindFlow, kindCounter, kindCode, kindSession} {
		if p := s.prefix + k; strings.HasPrefix(p, s.epochPrefix) || strings.HasPrefix(s.epochPrefix, p) {
			return nil, fmt.Errorf("redisstore: 纪元的前缀 %q 与别的键 (%q 开头) 重叠", s.epochPrefix, p)
		}
	}
	return s, nil
}

// minEpochPrefixBytes 纪元前缀的最短长度 (含结尾的分隔符)。
const minEpochPrefixBytes = 4

// dedicatedPrefix 前缀够长、又以分隔符结尾 (下一个字符起才是用户编号, 不会是别的键的名字的一半)。
func dedicatedPrefix(p string) bool {
	if len(p) < minEpochPrefixBytes {
		return false
	}
	last := p[len(p)-1]
	return last < utf8.RuneSelf && !unicode.IsLetter(rune(last)) && !unicode.IsDigit(rune(last))
}

// scanKeys 对前缀为 prefix 的每个键调 fn (集群里几个主节点同时扫: fn 会被并发调用)。清理用: 量大时慢, 但不阻塞 Redis (SCAN 分批)。
func (s *Store) scanKeys(ctx context.Context, prefix string, fn func(ctx context.Context, c redis.Cmdable, key string) error) error {
	pattern := globEscape(prefix) + "*"
	scan := func(ctx context.Context, c redis.Cmdable) error {
		it := c.Scan(ctx, 0, pattern, 1000).Iterator()
		for it.Next(ctx) {
			if err := fn(ctx, c, it.Val()); err != nil {
				return err
			}
		}
		return it.Err()
	}
	if cc, ok := s.c.(*redis.ClusterClient); ok {
		return cc.ForEachMaster(ctx, func(ctx context.Context, node *redis.Client) error { return scan(ctx, node) })
	}
	return scan(ctx, s.c)
}

func globEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(`*?[]\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read 不会失败 (Go 1.24 起失败即进程崩溃)
	return hex.EncodeToString(b[:])
}

func unixCeil(t time.Time) int64 {
	s := t.Unix()
	if t.Nanosecond() > 0 {
		s++
	}
	return s
}

func timeOf(sec int64) time.Time { return time.Unix(sec, 0).UTC() }

func wrap(what string, err error) error { return fmt.Errorf("redisstore: %s: %w", what, err) }

// extendLua 脚本里共用的一段: 把键的过期推到 at (只往后推; 没有过期的键设上)。
const extendLua = `
local function extend(key, at)
  local cur = redis.call('EXPIRETIME', key)
  if cur == -1 or (cur >= 0 and cur < at) then redis.call('EXPIREAT', key, at) end
end
`
