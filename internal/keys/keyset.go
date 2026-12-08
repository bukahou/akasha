package keys

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
)

// KeySetSource 在用公钥集 (/jwks 输出、本服务验签认的) 以哪里为准。
type KeySetSource int

const (
	// SourceDatabase 以 signing_keys 表里未停用的行为准。
	SourceDatabase KeySetSource = iota
	// SourceCompare 仍以数据库为准; 另把挂载的公钥集与之比对, 不一致只记告警日志。
	SourceCompare
	// SourceMounted 只认挂载的公钥集 (上一把公钥文件 + 当前私钥推出的公钥), 数据库里的行一概不信。
	SourceMounted
)

// keySetSourceNames 配置里的写法。
var keySetSourceNames = map[KeySetSource]string{
	SourceDatabase: "database",
	SourceCompare:  "compare",
	SourceMounted:  "mounted",
}

// ParseKeySetSource 配置值 → 模式。不认识的值返回错误 (调用方据此拒绝启动)。
func ParseKeySetSource(v string) (KeySetSource, error) {
	for s, name := range keySetSourceNames {
		if v == name {
			return s, nil
		}
	}
	names := make([]string, 0, len(keySetSourceNames))
	for _, name := range keySetSourceNames {
		names = append(names, name)
	}
	sort.Strings(names)
	return 0, fmt.Errorf("不认识的取值 %q, 可选: %s", v, strings.Join(names, " / "))
}

func (s KeySetSource) String() string {
	if name, ok := keySetSourceNames[s]; ok {
		return name
	}
	return fmt.Sprintf("KeySetSource(%d)", int(s))
}

// trustsDatabase 在用公钥集是否取自数据库。取自数据库时, 当前公钥登记不进去就不该启动
// (/jwks 里会没有它); 只认挂载的时, 数据库只留历史, 登记失败不影响签发与验签。
func (s KeySetSource) trustsDatabase() bool { return s != SourceMounted }

// PublicKey 在用公钥集里的一把。kid 由公钥内容算出 (fingerprint)。
type PublicKey struct {
	Kid string
	Key *rsa.PublicKey
	pem string
}

// NewPublicKey 算出公钥的 kid。
func NewPublicKey(pub *rsa.PublicKey) (PublicKey, error) {
	kid, publicPEM, err := fingerprint(pub)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{Kid: kid, Key: pub, pem: publicPEM}, nil
}

// PEM 公钥的 PKIX PEM (登记进 signing_keys 的形式)。
func (k PublicKey) PEM() string { return k.pem }

// PublicKeySource 在用公钥集的来源。三种模式各一个实现, 由 NewPublicKeySource 按模式挑。
//
// 返回的顺序就是 /jwks 里 keys 的顺序。查不到任何一把不是错误 (返回空集);
// 来源本身出错 (查库失败) 才返回错误。
type PublicKeySource interface {
	LoadActivePublicKeys(ctx context.Context) ([]PublicKey, error)
}

// ErrUnknownKid 令牌头部的 kid 不在在用公钥集里。
var ErrUnknownKid = errors.New("未知的 kid")

// 留痕日志的事件名 (固定, 便于检索)。字段里只有 kid, 没有公钥内容。
const (
	// eventKeySetMismatch 比对模式: 挂载的公钥集与数据库里在用的不一致
	eventKeySetMismatch = "keyset.mismatch"
	// eventKeySetMatch 比对模式: 两边一致 (启动时第一次比对, 以及从不一致恢复时)
	eventKeySetMatch = "keyset.match"
	// eventKeySetInvalidRow signing_keys 里有在用的行用不了 (已跳过)
	eventKeySetInvalidRow = "keyset.invalid_row"
	// eventKeySetRefreshFailed 刷新在用公钥集失败, 继续用上一份
	eventKeySetRefreshFailed = "keyset.refresh_failed"
	// eventKeySetRegisterFailed 只认挂载的公钥集时, 当前公钥登记进数据库失败 (不影响签发与验签)
	eventKeySetRegisterFailed = "keyset.register_failed"
)

// 在用公钥集缓存的几个时长。
const (
	// keySetRefreshInterval 后台定期刷新的间隔: 别的实例登记了新公钥时, 本实例的 /jwks
	// 最多晚这么久才出现它。一次刷新是一条只读查询, 与请求量无关。
	keySetRefreshInterval = 30 * time.Second
	// keySetLoadTimeout 一次载入的时限 (调用方的 ctx 更早结束时以它为准)。
	keySetLoadTimeout = 5 * time.Second
	// unknownKidMinAge 遇到没见过的 kid 时, 公钥集至少要旧到这个程度才去重新载入:
	// 随便伪造一个 kid 就能让请求打到数据库, 这一条把它压到每个实例每 10 秒最多一次。
	unknownKidMinAge = 10 * time.Second
	// reloadFailureBackoff 上一次载入失败后, 至少隔这么久才因没见过的 kid 再试。
	// 失败不算"刚载入过" (否则一次失败会让新公钥整整一个间隔都认不出), 但也不能每个请求都去试。
	reloadFailureBackoff = 2 * time.Second
)

// ActiveKeySet 进程内的在用公钥集: /jwks 与验签都从这里取, 请求路径上不查库。
//
// 载入第一份 (OpenActiveKeySet) 失败就不启动; 之后由 RunRefresh 定期刷新, 验签遇到
// 没见过的 kid 时也可能有节制地刷新一次。刷新失败时继续用上一份并留痕, /jwks 不会因此失败。
type ActiveKeySet struct {
	source PublicKeySource
	logger *slog.Logger

	// 以下取包级常量; 测试里改小
	loadTimeout      time.Duration
	refreshInterval  time.Duration
	unknownKidMinAge time.Duration
	failureBackoff   time.Duration
	now              func() time.Time

	// reload 同一时间只有一次载入 (后台刷新与按 kid 刷新共用)
	reload sync.Mutex

	mu       sync.RWMutex
	snapshot keySnapshot
	loadedAt time.Time // 最近一次【成功】载入的时刻
	failedAt time.Time // 最近一次载入失败的时刻
}

// keySnapshot 一次载入的结果, 载入后不再修改 (换的是整份)。
type keySnapshot struct {
	byKid map[string]*rsa.PublicKey
	kids  []string
	jwks  *JWKSet
}

func newKeySnapshot(list []PublicKey) (keySnapshot, error) {
	jwks, err := buildJWKSet(list)
	if err != nil {
		return keySnapshot{}, err
	}
	snap := keySnapshot{byKid: make(map[string]*rsa.PublicKey, len(list)), kids: make([]string, 0, len(list)), jwks: jwks}
	for _, k := range list {
		snap.byKid[k.Kid] = k.Key
		snap.kids = append(snap.kids, k.Kid)
	}
	return snap, nil
}

// OpenActiveKeySet 从 source 载入第一份在用公钥集; 失败返回错误 (调用方据此拒绝启动)。
// logger 为 nil 时用 slog.Default()。
func OpenActiveKeySet(ctx context.Context, source PublicKeySource, logger *slog.Logger) (*ActiveKeySet, error) {
	s := newActiveKeySet(source, logger)
	if err := s.reloadNow(ctx); err != nil {
		return nil, fmt.Errorf("载入在用公钥集失败: %w", err)
	}
	return s, nil
}

func newActiveKeySet(source PublicKeySource, logger *slog.Logger) *ActiveKeySet {
	if logger == nil {
		logger = slog.Default()
	}
	return &ActiveKeySet{
		source:           source,
		logger:           logger,
		loadTimeout:      keySetLoadTimeout,
		refreshInterval:  keySetRefreshInterval,
		unknownKidMinAge: unknownKidMinAge,
		failureBackoff:   reloadFailureBackoff,
		now:              time.Now,
	}
}

// PublishedKeySet /jwks 的响应体。返回的是共享的只读快照, 调用方不得修改。
func (s *ActiveKeySet) PublishedKeySet() *JWKSet {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot.jwks
}

// Publishes kid 是否在在用公钥集里 (就绪检查用: 当前签名用的公钥要在里面, 下游才验得过)。
func (s *ActiveKeySet) Publishes(kid string) bool { return s.lookup(kid) != nil }

// PublishedKids 在用公钥集里的 kid, 按 /jwks 的顺序 (启动日志用)。
func (s *ActiveKeySet) PublishedKids() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.snapshot.kids...)
}

// RunRefresh 定期刷新在用公钥集, 阻塞直到 ctx 取消。失败时留痕并继续用上一份。
func (s *ActiveKeySet) RunRefresh(ctx context.Context) {
	ticker := time.NewTicker(s.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.reloadNow(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				s.logRefreshFailure(ctx, "periodic", err)
			}
		}
	}
}

// publicKeyByKid 按 kid 取公钥。没见过的 kid 可能是别的实例刚登记的新公钥 (数据库为准时),
// 这时有节制地重新载入一次再查: 公钥集够旧 (unknownKidMinAge) 且最近没失败过
// (reloadFailureBackoff) 才去。载入受 ctx 与 loadTimeout 约束。
func (s *ActiveKeySet) publicKeyByKid(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if pub := s.lookup(kid); pub != nil {
		return pub, nil
	}
	s.reload.Lock()
	defer s.reload.Unlock()
	// 排队期间别人可能刚载入过
	if pub := s.lookup(kid); pub != nil {
		return pub, nil
	}
	if !s.reloadDue() {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKid, kid)
	}
	if err := s.loadLocked(ctx); err != nil {
		s.logRefreshFailure(ctx, "unknown_kid", err)
		return nil, fmt.Errorf("刷新在用公钥集失败: %w", err)
	}
	if pub := s.lookup(kid); pub != nil {
		return pub, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrUnknownKid, kid)
}

func (s *ActiveKeySet) lookup(kid string) *rsa.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot.byKid[kid]
}

// reloadDue 因没见过的 kid 去重新载入是否合适。
func (s *ActiveKeySet) reloadDue() bool {
	now := s.now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return now.Sub(s.loadedAt) >= s.unknownKidMinAge && now.Sub(s.failedAt) >= s.failureBackoff
}

func (s *ActiveKeySet) reloadNow(ctx context.Context) error {
	s.reload.Lock()
	defer s.reload.Unlock()
	return s.loadLocked(ctx)
}

// loadLocked 载入一次 (调用方持有 reload)。成功才换快照、记成功时刻; 失败只记失败时刻,
// 快照不动。
func (s *ActiveKeySet) loadLocked(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.loadTimeout)
	defer cancel()
	list, err := s.source.LoadActivePublicKeys(ctx)
	var snap keySnapshot
	if err == nil {
		snap, err = newKeySnapshot(list)
	}
	at := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.failedAt = at
		return err
	}
	s.snapshot = snap
	s.loadedAt = at
	return nil
}

func (s *ActiveKeySet) logRefreshFailure(ctx context.Context, trigger string, err error) {
	s.mu.RLock()
	loadedAt := s.loadedAt
	s.mu.RUnlock()
	s.logger.WarnContext(ctx, "刷新在用公钥集失败, 继续用上一份", "event", eventKeySetRefreshFailed,
		"trigger", trigger, "err", err, "loaded_at", loadedAt.UTC().Format(time.RFC3339))
}
