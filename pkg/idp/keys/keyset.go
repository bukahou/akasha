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
	// SourceMounted 只认挂载的公钥集 (附加公钥文件 + 当前私钥推出的公钥), 数据库里的行一概不信。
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

// errNoPublicKey / errNoPrivateKey 调用方没给密钥。
var (
	errNoPublicKey  = errors.New("公钥为空")
	errNoPrivateKey = errors.New("私钥为空")
)

// NewPublicKey 算出公钥的 kid。
func NewPublicKey(pub *rsa.PublicKey) (PublicKey, error) {
	if pub == nil || pub.N == nil {
		return PublicKey{}, errNoPublicKey
	}
	kid, publicPEM, err := fingerprint(pub)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{Kid: kid, Key: pub, pem: publicPEM}, nil
}

// PEM 公钥的 PKIX PEM (登记进公钥登记簿的形式)。
func (k PublicKey) PEM() string { return k.pem }

// PublicKeySource 在用公钥集的来源。三种模式各一个实现, 由 NewPublicKeySource 按模式挑。
//
// 返回的顺序就是 /jwks 里 keys 的顺序。查不到任何一把不是错误 (返回空集);
// 来源本身出错 (查库失败) 才返回错误。
type PublicKeySource interface {
	LoadActivePublicKeys(ctx context.Context) ([]PublicKey, error)
}

// ErrUnknownKid 令牌头部的 kid 不在在用公钥集里: 令牌不对。
var ErrUnknownKid = errors.New("未知的 kid")

// ErrVerificationUnavailable 这会儿验不了, 不是令牌不对: 遇到没见过的 kid, 而在用公钥集取不到最新的一份
// (数据库故障、超时等)。调用方回「稍后再试」(5xx), 不回「令牌无效」。
var ErrVerificationUnavailable = errors.New("暂时无法验签")

// ErrSigningKeyNotPublished 当前签名私钥的公钥不在公布的公钥集里: 签出的每一张令牌下游都验不过。
var ErrSigningKeyNotPublished = errors.New("当前签名私钥的公钥不在公布的公钥集里, 签出的令牌下游都验不过")

// 留痕日志的事件名 (固定, 便于检索)。字段里只有 kid, 没有公钥内容。
const (
	// eventKeySetMismatch 比对模式: 挂载的公钥集与数据库里在用的不一致
	eventKeySetMismatch = "keyset.mismatch"
	// eventKeySetMatch 比对模式: 两边一致 (启动时第一次比对, 以及从不一致恢复时)
	eventKeySetMatch = "keyset.match"
	// eventKeySetInvalidRow 公钥登记簿里有在用的行用不了 (已跳过)
	eventKeySetInvalidRow = "keyset.invalid_row"
	// eventKeySetRefreshFailed 刷新在用公钥集失败, 继续用上一份
	eventKeySetRefreshFailed = "keyset.refresh_failed"
	// eventKeySetRegisterFailed 只认挂载的公钥集时, 当前公钥登记进数据库失败 (不影响签发与验签)
	eventKeySetRegisterFailed = "keyset.register_failed"
	// eventKeySetRejected 刷新得到的公钥集里没有当前签名用的那一把 (或一把都没有): 没换上, 继续用上一份
	eventKeySetRejected = "keyset.rejected"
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
// 没见过的 kid 时也可能有节制地刷新一次。刷新失败、或得到的一份里没有当前签名用的那一把 (见 RequirePublished)
// 时继续用上一份并留痕, /jwks 不会因此失败, 也不会少掉正在用来签名的那把。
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

	mu          sync.RWMutex
	snapshot    keySnapshot
	loadedAt    time.Time // 最近一次【成功】载入的时刻
	failedAt    time.Time // 最近一次载入失败的时刻
	stale       bool      // 最近一次载入失败了 (之后还没成功过): 没见过的 kid 说不清是不对还是没跟上
	requiredKid string    // 必须在集合里的那一把 (RequirePublished); 空 = 没有要求
	pending     *pendingLoad
	rejected    repeatGate // 「没换上」的告警去重
}

// pendingLoad 因没见过的 kid 触发、还没做完的那一次载入: 期间来的请求等同一次, 不各开一次。
type pendingLoad struct {
	done chan struct{} // 做完时关闭
	err  error         // done 关闭之后才能读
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

// RequirePublished 要求 kid (当前签名私钥的公钥) 一直在集合里: 现在不在就返回 ErrSigningKeyNotPublished;
// 之后刷新得到的一份里没有它时不换上, 继续用上一份并告警, 等来源恢复。OpenPublicKeys 与 idp.NewEngine 都会调它。
func (s *ActiveKeySet) RequirePublished(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshot.byKid[kid] == nil {
		return fmt.Errorf("%w (kid %s; 在用的有 %d 把: %s)", ErrSigningKeyNotPublished, kid, len(s.snapshot.kids), strings.Join(s.snapshot.kids, ", "))
	}
	s.requiredKid = kid
	return nil
}

// publicKeyByKid 按 kid 取公钥。没见过的 kid 可能是别的实例刚登记的新公钥 (数据库为准时),
// 这时有节制地重新载入一次再查: 公钥集够旧 (unknownKidMinAge) 且最近没失败过
// (reloadFailureBackoff) 才去。
//
// 载入用自己的时限 (loadTimeout), 不跟着 ctx 走: 请求方断开时载入照样做完, 不算失败 —— 否则谁都能靠
// 「发一个陌生的 kid 就断开」让新公钥一直认不出来。ctx 只管这个请求等多久。
//
// 认不出时分两种: 公钥集是新的 → ErrUnknownKid (令牌不对); 没取到最新的一份 → ErrVerificationUnavailable。
func (s *ActiveKeySet) publicKeyByKid(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	load, err := s.loadForUnknownKid(ctx, kid)
	if err != nil {
		return nil, err
	}
	if load != nil {
		select {
		case <-load.done:
			err = load.err
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	if pub := s.lookup(kid); pub != nil {
		return pub, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: 刷新在用公钥集失败: %w", ErrVerificationUnavailable, err)
	}
	return nil, fmt.Errorf("%w: %s", ErrUnknownKid, kid)
}

// loadForUnknownKid 要不要为没见过的 kid 去载入一次: 已经认得返回 nil 与 nil; 正有一次在做就等那一次; 不该去的返回错误。
func (s *ActiveKeySet) loadForUnknownKid(ctx context.Context, kid string) (*pendingLoad, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshot.byKid[kid] != nil {
		return nil, nil
	}
	if s.pending != nil {
		return s.pending, nil
	}
	now := s.now()
	if now.Sub(s.loadedAt) < s.unknownKidMinAge || now.Sub(s.failedAt) < s.failureBackoff {
		if s.stale {
			return nil, fmt.Errorf("%w: 上一次刷新在用公钥集失败, 还没到重试的时候", ErrVerificationUnavailable)
		}
		return nil, fmt.Errorf("%w: %s", ErrUnknownKid, kid)
	}
	load := &pendingLoad{done: make(chan struct{})}
	s.pending = load
	go s.runPending(context.WithoutCancel(ctx), load)
	return load, nil
}

func (s *ActiveKeySet) runPending(ctx context.Context, load *pendingLoad) {
	defer func() {
		// 来源可能是宿主写的 (KeyRegistry): 它 panic 不能带走整个进程
		if p := recover(); p != nil {
			load.err = fmt.Errorf("载入在用公钥集时 panic: %v", p)
			s.markFailed()
		}
		if load.err != nil {
			s.logRefreshFailure(ctx, "unknown_kid", load.err)
		}
		s.mu.Lock()
		s.pending = nil
		s.mu.Unlock()
		close(load.done)
	}()
	load.err = s.reloadNow(ctx)
}

func (s *ActiveKeySet) lookup(kid string) *rsa.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snapshot.byKid[kid]
}

func (s *ActiveKeySet) reloadNow(ctx context.Context) error {
	s.reload.Lock()
	defer s.reload.Unlock()
	return s.loadLocked(ctx)
}

// loadLocked 载入一次 (调用方持有 reload)。成功才换快照、记成功时刻; 失败只记失败时刻,
// 快照不动。得到的一份缺了必须在的那一把 (见 checkAdoptable) 也算失败。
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
	if err == nil {
		err = s.checkAdoptable(snap)
	}
	if err != nil {
		s.failedAt, s.stale = at, true
		return err
	}
	s.snapshot = snap
	s.loadedAt, s.stale = at, false
	s.rejected = repeatGate{}
	return nil
}

// checkAdoptable 新载入的一份能不能换上 (调用方持有 mu): 不能少了当前签名用的那一把; 原来有公钥时, 也不能一把都没有。
// 换上的话, /jwks 里就没有正在签名的那把, 新签的令牌下游立刻全都验不过; 而上一份仍然是对的。
func (s *ActiveKeySet) checkAdoptable(snap keySnapshot) error {
	if s.requiredKid != "" && snap.byKid[s.requiredKid] == nil {
		return &rejectedKeySetError{missingKid: s.requiredKid, kids: snap.kids}
	}
	if len(snap.kids) == 0 && len(s.snapshot.kids) > 0 {
		return &rejectedKeySetError{}
	}
	return nil
}

// rejectedKeySetError 载入成功, 但得到的一份不能换上。
type rejectedKeySetError struct {
	missingKid string // 缺了哪一把; 空 = 一把都没有
	kids       []string
}

func (e *rejectedKeySetError) Error() string {
	if e.missingKid == "" {
		return "来源里一把在用的公钥都没有"
	}
	return "来源里在用的公钥没有当前签名用的那一把 (kid " + e.missingKid + ")"
}

func (s *ActiveKeySet) markFailed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failedAt, s.stale = s.now(), true
}

func (s *ActiveKeySet) logRefreshFailure(ctx context.Context, trigger string, err error) {
	s.mu.Lock()
	loadedAt := s.loadedAt
	var rejected *rejectedKeySetError
	isRejected := errors.As(err, &rejected)
	due := !isRejected || s.rejected.due(rejected.Error(), s.now())
	s.mu.Unlock()
	if !due {
		return
	}
	at := loadedAt.UTC().Format(time.RFC3339)
	if isRejected {
		s.logger.ErrorContext(ctx, "刷新得到的公钥集不能用, 没有换上, 继续用上一份; 检查登记簿里当前这把是不是被停用了 (重启会起不来)",
			"event", eventKeySetRejected, "trigger", trigger, "reason", rejected.Error(), "kids", rejected.kids, "loaded_at", at)
		return
	}
	s.logger.WarnContext(ctx, "刷新在用公钥集失败, 继续用上一份", "event", eventKeySetRefreshFailed,
		"trigger", trigger, "err", err, "loaded_at", at)
}
