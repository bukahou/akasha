package clientmeta

import (
	"context"
	"crypto/x509"
	"log/slog"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
)

// 留痕日志的事件名 (固定, 便于检索)。每一条都对应一次真正向外发出的请求, 而向外发请求的
// 次数受 FetchLimits 限制, 所以这些日志的条数也有上限。
const (
	eventFetched     = "client_metadata.fetched"
	eventFetchFailed = "client_metadata.fetch_failed"
	eventStaleUsed   = "client_metadata.stale_used"
)

// 取文档次数的默认上限 (只数真正向外发出的请求, 缓存命中不算)。
//
// 正常使用时, 一个客户端的文档几分钟到一天才取一次 (见 cache.go), 一个人加一次连接最多
// 触发一两次; 只有不停地换着编新网址的请求才会用到这些配额。按来源: 平均 10 秒一次,
// 一次最多连着 5 次。全体: 平均 2 秒一次, 一次最多连着 20 次 —— 全体的配额被人刷完时,
// 缓存里已有的客户端照常可用, 只有新出现的客户端要等。
var (
	DefaultSourceFetchRule = ratelimit.Rule{Rate: 0.1, Burst: 5}
	DefaultGlobalFetchRule = ratelimit.Rule{Rate: 0.5, Burst: 20}
)

// Options 按网址认客户端的配置。
type Options struct {
	// Prefixes 可信前缀; 一个都没有时 Directory 什么都不认 (与功能关着相同)
	Prefixes TrustedPrefixes
	// SourceKey 这次请求的来源 (按来源限制取文档次数); nil 时所有请求算同一个来源
	SourceKey func(ctx context.Context) string
	// MaxSourceKeys 按来源计数的表最多记多少个来源 (满了丢最久没用的)
	MaxSourceKeys int
	// SourceFetchRule、GlobalFetchRule 取文档次数的上限; 零值 = 默认值
	SourceFetchRule, GlobalFetchRule ratelimit.Rule

	// Reserved 哪些网址不能当 client_id (签发方与资源的地址: 「谁签的」「给谁用的」「谁在用」会分不清,
	// draft-ietf-oauth-client-id-metadata-document §10.1); 当成不存在, 也不去取。nil = 没有
	Reserved func(clientID string) bool
	// OnMismatch 取到的说明文件写的是别的网址: 这个网址上现在放的是别人的文件, 之前签给它的应当作废 (同上 §6.1)。
	// 每次真的取到才调一次, 同步, 要自己限时。nil = 不管
	OnMismatch func(ctx context.Context, clientID string)

	// Dial 建立连接; nil = publicOnlyDial (每次连接检查对端是公网地址)。只有测试注入别的
	Dial DialFunc
	// RootCAs 验证对方 TLS 证书用的根证书; nil = 系统的
	RootCAs *x509.CertPool
	// Now 当前时刻; nil = time.Now
	Now func() time.Time
	// FetchTimeout 一次取文档的总时限; 0 = 默认 (5 秒)
	FetchTimeout time.Duration
	// Logger 取文档的留痕; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
}

// Directory 按网址认客户端 (client.Directory 的实现之一, 前信道用: 可能去取文档)。
//
// 只认落在可信前缀下的 client_id; 别的返回 client.ErrClientNotFound, 与它不存在一样 ——
// 所以功能关着 (没有前缀) 时, 一切与只有固定名单时相同。取不到文档或文档不合格时返回
// *client.MetadataError。
type Directory struct {
	accepted
	onMismatch func(ctx context.Context, clientID string)

	fetcher   *fetcher
	now       func() time.Time
	sourceKey func(ctx context.Context) string
	perSource ratelimit.Limiter
	global    ratelimit.Limiter
	logger    *slog.Logger

	// fetchDocument 取文档并认成客户端 (fetchClient; 测试里换成会出事的)
	fetchDocument func(ctx context.Context, clientID string) (*client.Client, time.Duration, *fetchError)

	mu       sync.Mutex
	docs     *lru[cachedDocument]
	failures *lru[*client.MetadataError]
	// inflight 正在取的文档: 同一个客户端的并发请求等同一次, 不各取各的
	inflight map[string]*documentFetch
}

// documentFetch 一次正在进行的取文档。client 与 err 在 done 关上之前写好, 之后只读。
type documentFetch struct {
	done   chan struct{}
	client *client.Client
	err    error
}

// wait 等这一次取完, 大家得到同一个结果; 自己的请求取消了就先走, 不影响那一次。
func (f *documentFetch) wait(ctx context.Context) (*client.Client, error) {
	select {
	case <-f.done:
		return f.client, f.err
	case <-ctx.Done():
		return nil, &client.MetadataError{Reason: reasonCanceled, Transient: true, Err: ctx.Err()}
	}
}

// cachedDocument 缓存里的一份文档 (已校验, 认成了客户端)。
type cachedDocument struct {
	client *client.Client
	// freshUntil 这之前直接用; 之后要重新取, 取的时候遇到暂时性的失败还可以接着用
	// (存进表时的到期时刻是 freshUntil + staleFor)
	freshUntil time.Time
}

var _ client.Directory = (*Directory)(nil)

// NewDirectory 建一个按网址认客户端的 Directory。
func NewDirectory(o Options) (*Directory, error) {
	dial := o.Dial
	if dial == nil {
		dial = publicOnlyDial()
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	sourceRule, globalRule := o.SourceFetchRule, o.GlobalFetchRule
	if sourceRule == (ratelimit.Rule{}) {
		sourceRule = DefaultSourceFetchRule
	}
	if globalRule == (ratelimit.Rule{}) {
		globalRule = DefaultGlobalFetchRule
	}
	maxKeys := o.MaxSourceKeys
	if maxKeys < 1 {
		maxKeys = 10000
	}
	perSource, err := ratelimit.NewMemory(sourceRule, maxKeys)
	if err != nil {
		return nil, err
	}
	global, err := ratelimit.NewMemory(globalRule, 1)
	if err != nil {
		return nil, err
	}
	d := &Directory{
		inflight:   make(map[string]*documentFetch),
		accepted:   accepted{prefixes: o.Prefixes, reserved: o.Reserved},
		onMismatch: o.OnMismatch,
		fetcher:    newFetcher(dial, o.RootCAs, o.FetchTimeout),
		now:        now,
		sourceKey:  o.SourceKey,
		perSource:  ratelimit.WithRejectionLog(perSource, "client-metadata-source", o.Logger),
		global:     ratelimit.WithRejectionLog(global, "client-metadata-global", o.Logger),
		logger:     o.Logger,
		docs:       newLRU[cachedDocument](maxCachedDocuments),
		failures:   newLRU[*client.MetadataError](maxCachedFailures),
	}
	d.fetchDocument = d.fetchClient
	return d, nil
}

// log nil 时取写日志那一刻的 slog.Default() (进程换了默认 logger 也跟得上)。
func (d *Directory) log() *slog.Logger {
	if d.logger == nil {
		return slog.Default()
	}
	return d.logger
}

// FindByClientID 认出 client_id 网址对应的客户端: 先看缓存, 没有 (或过期) 才去取文档。同一个客户端正有人在取时,
// 等那一次的结果。
func (d *Directory) FindByClientID(ctx context.Context, clientID string) (*client.Client, error) {
	if !d.accepts(clientID) {
		return nil, client.ErrClientNotFound
	}
	now := d.now()
	d.mu.Lock()
	doc, hasDoc := d.docs.get(clientID, now)
	if hasDoc && now.Before(doc.freshUntil) {
		d.mu.Unlock()
		return doc.client, nil
	}
	if failed, ok := d.failures.get(clientID, now); ok {
		d.mu.Unlock()
		// 刚失败过, 这一会儿不再去取。暂时性的失败而手里还有旧文档时接着用旧的
		if failed.Transient && hasDoc {
			return doc.client, nil
		}
		return nil, failed
	}
	if running, ok := d.inflight[clientID]; ok {
		d.mu.Unlock()
		return running.wait(ctx)
	}
	// 与登记成「正在取」在同一把锁里: 合并掉的请求不占取文档的次数
	if !d.allowFetch(ctx) {
		d.mu.Unlock()
		if hasDoc {
			return doc.client, nil
		}
		// 这是本服务这边的限制, 不记进失败表 (那会让配额恢复之后仍被拒一会儿)
		return nil, &client.MetadataError{Reason: reasonRateLimited, Transient: true}
	}
	running := &documentFetch{done: make(chan struct{})}
	d.inflight[clientID] = running
	d.mu.Unlock()

	// 半路 panic 时等着的也要有个结果; panic 照旧交给外层
	running.err = &client.MetadataError{Reason: reasonNetwork, Transient: true}
	defer func() {
		d.mu.Lock()
		delete(d.inflight, clientID)
		d.mu.Unlock()
		close(running.done)
	}()
	running.client, running.err = d.refetch(ctx, clientID, doc.client)
	return running.client, running.err
}

// refetch 去取一次文档, 把结果 (或失败) 记进缓存。stale 是手里过期了的那一份 (没有为 nil), 暂时取不到时接着用。
func (d *Directory) refetch(ctx context.Context, clientID string, stale *client.Client) (*client.Client, error) {
	// 取文档不随请求一起取消: 用户关掉页面时取到一半的结果照样记下, 不把「被取消」当成对方的失败
	c, cacheFor, ferr := d.fetchDocument(context.WithoutCancel(ctx), clientID)
	if ferr != nil && ferr.reason == ReasonClientIDMismatch && d.onMismatch != nil {
		d.onMismatch(ctx, clientID)
	}
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if ferr != nil {
		merr := &client.MetadataError{Reason: ferr.reason, Transient: ferr.transient, Err: ferr}
		d.log().WarnContext(ctx, "取客户端说明文档失败", "event", eventFetchFailed, "client_id", clientID,
			"reason", ferr.reason, "transient", ferr.transient, "status", ferr.status, "err", ferr.Error())
		d.failures.put(clientID, merr, now.Add(failureFor))
		if ferr.transient && stale != nil {
			d.log().WarnContext(ctx, "暂时取不到客户端说明文档, 接着用上次取到的", "event", eventStaleUsed, "client_id", clientID)
			return stale, nil
		}
		// 不是暂时性的失败 (文档没了、改坏了): 上次取到的也不再用
		d.docs.remove(clientID)
		return nil, merr
	}
	d.log().InfoContext(ctx, "取到客户端说明文档", "event", eventFetched, "client_id", clientID,
		"cache_seconds", int64(cacheFor/time.Second))
	d.docs.put(clientID, cachedDocument{client: c, freshUntil: now.Add(cacheFor)}, now.Add(cacheFor+staleFor))
	d.failures.remove(clientID)
	return c, nil
}

// allowFetch 这次能不能向外取: 按来源与全体两道次数上限都要过。
func (d *Directory) allowFetch(ctx context.Context) bool {
	key := "unknown"
	if d.sourceKey != nil {
		key = d.sourceKey(ctx)
	}
	if !d.perSource.Take(ctx, key).Allowed {
		return false
	}
	return d.global.Take(ctx, "all").Allowed
}

// fetchClient 取文档、校验, 认成客户端; 返回缓存时长 (已套上下限)。
func (d *Directory) fetchClient(ctx context.Context, clientID string) (*client.Client, time.Duration, *fetchError) {
	got, ferr := d.fetcher.fetch(ctx, clientID)
	if ferr != nil {
		return nil, 0, ferr
	}
	c, ferr := clientFromDocument(clientID, got.body)
	if ferr != nil {
		return nil, 0, ferr
	}
	return c, clampCacheFor(got.cacheFor, got.hasCacheFor), nil
}

// Offline 后信道 (/token、/revoke) 与只需要名字的地方用的视图: 不取文档, 只按可信前缀认。
//
// # 为什么后信道不取文档
//
// 换令牌与刷新时要核对的东西都在本服务自己手里: 授权码绑着签发时核对过的回调地址与 PKCE,
// refresh 绑着 client_id; 这类客户端是公开客户端, 没有密钥可核对 (文档里也不许有)。
// 文档里没有一项是换令牌时还要用的, 去取只会把对方的可用性变成刷新的前提 ——
// 进程重启、缓存过期之后, 已经发出去的 refresh 照样能刷新。
//
// 仍然只认落在可信前缀下的: 部署者删掉一个前缀, 它下面的客户端手里的 refresh 下次刷新
// 即 invalid_client。认出来的客户端没有回调地址与登出回跳地址 (前信道的事不能用它做),
// 名字是 client_id 网址的主机。
func (d *Directory) Offline() client.Directory {
	return offlineDirectory{d.accepted}
}

type offlineDirectory struct{ accepted }

// accepted 哪些网址可以当 client_id, 两种视图共用。
type accepted struct {
	prefixes TrustedPrefixes
	reserved func(clientID string) bool
}

func (a accepted) accepts(clientID string) bool {
	return a.prefixes.Covers(clientID) && (a.reserved == nil || !a.reserved(clientID))
}

func (o offlineDirectory) FindByClientID(_ context.Context, clientID string) (*client.Client, error) {
	if !o.accepts(clientID) {
		return nil, client.ErrClientNotFound
	}
	return &client.Client{
		ClientID:             clientID,
		ClientType:           client.TypePublic,
		Name:                 displayHost(clientID),
		FromMetadataDocument: true,
	}, nil
}
