// akasha — 第一方身份联邦中枢 (OIDC IdP)。
//
// 本文件是**装配蓝图**: 只负责"把零件按依赖顺序拼起来", 不含任何业务逻辑。
// akasha 服务 = 身份内核库 pkg/idp + 外壳: 各 feature 由库的入口 idp.NewEngine 一次装配;
// 外壳只管配置、数据库与表结构、存储实现、HTTP 服务与全局中间件、追踪、命令行。
// 想知道某个行为在哪实现, 看下面的路由表定位到 feature 包即可。
//
// # 启动顺序 (每步 fail-fast, 起不来就退出 — 半残状态的 IdP 比不可用更危险)
//
//	① 日志: JSON handler (对齐集群日志采集; msg 中文给人读, key 英文给机器解析);
//	   请求里的日志自动带上请求编号与来源地址 (server.NewContextLogHandler)
//	② 配置: 全量 env → Config struct (缺关键项在这一步就炸)
//	③ 存储: GORM/MySQL 连接池; 表结构版本低于程序需要的就不启动 (迁移由人执行)
//	④ 密钥: 加载 RSA 私钥, 公钥登记进 signing_keys (历史), 载入在用公钥集 (/jwks 与验签)
//	⑤ 装配: 读客户端名单与资源登记、给出上游的说明, 交给 idp.NewEngine (存储是本服务的 GORM 实现;
//	   托管形: 库的登录页与同意页, 每次经上游登录)
//	⑥ 路由: 内核挂上它的全部端点 (engine.Register), 外壳挂健康探针; 外面包一层全局中间件 (server.Wrap)
//	⑦ 后台: engine.Run —— 定期删除过期的一次性凭证; 定期刷新在用公钥集; 没取到的上游发现文档接着取
//	⑧ 运行: 阻塞直到信号, 10s 优雅关停
//
// ③ 后半到 ⑥ 在 assemble 里: 由配置与连好的数据库得到整个服务的 handler 与后台任务,
// 不碰进程级的东西 (日志的默认 handler、监听端口、退出码), 测试因此能在进程内起完整的服务。
//
// # 无【会话】设计 —— 注意不是"无状态"
//
// akasha 【不保留任何登录态】—— 没有 sessions 表, 没有登录 cookie, 没有登出。
// 但它【有状态】: 七张表, 其中 users / federated_identities / pairwise_subs / signing_keys
// 都是长期数据; 客户端名单是随部署挂载的文件。
// 两者混为一谈会产生"既然无状态, 为什么还要注册 client"这类困惑 ——
// 注册解决的是"code 该送到哪、谁在要身份", 与有没有登录态无关。
// 每一次 /authorize 都意味着重新走一遍上游认证。
//
// 放弃的是 SSO (从 geass 登录后进 atlhyper 不会免登录); 换来的是: 应用之间
// 彻底无关联 (与 pairwise sub 的隔离立场一致)、用户随时能换上游账号 (中枢会话
// 会把人静默钉死在第一次登录的账号上)、以及一个真正无状态的服务。
// 体验损失有限 —— 上游自己有会话, 重走一遍通常只是几百毫秒的静默重定向。
//
// # 依赖方向 (架构红线, 不允许反向)
//
// 带 idp/ 的是身份内核库 pkg/idp 里的包, idp 是库的入口包本身 (独立模块; 库内各包之间的方向见
// pkg/idp/arch_test.go, 本进程内各包与启动程序的方向见 cmd/akasha/arch_test.go)。外壳依赖库, 库不引用外壳。
//
//	cmd/akasha  → config / server / storage / telemetry / idp (入口) / 外壳自己读写的库类型
//	              (idp/client、idp/resource 的文件, idp/keys 的公钥集来源, idp/federation 的上游说明,
//	               idp/clientmeta 的可信前缀, idp/ratelimit 的规则, idp/i18n 的语言, idp/op 的端点种类)
//	storage     → idp/op / idp/consent / idp/account / idp/keys / idp/store (连接与迁移; 授权记录、同意记录、账号存储与公钥登记簿的 GORM 实现)
//	server      → idp/ratelimit / idp/securityheaders (全局中间件: 请求编号、访问日志、安全头、崩溃兜底、按来源地址限流)
//	telemetry   → server / idp/ratelimit    (追踪: 服务端 span, 只读标准 OTEL_*; 没配端点时不启用)
//	config      → 无                        (环境变量 → 配置)
//
//	idp            → 各子包 (入口: 一次装配, 对外只有 Engine; 不含 conformance)
//	idp/op         → idp/consent / idp/keys / idp/client / idp/account / idp/audit / idp/resource / idp/ratelimit / idp/rp (协议层调所有下层)
//	idp/consent    → idp/account / idp/audit / idp/i18n / idp/securityheaders (同意页与同意记录、全站共用的提示页; op 的能力经注入送达)
//	idp/federation → idp/account / idp/audit / idp/rp (上游 broker; 协议部分用 rp)
//	idp/audit      → idp/account            (事件通知; 本服务不接收, Config.Events 为 nil)
//	idp/login      → idp/i18n               (纯渲染器; op 的判据经注入送达)
//	idp/clientmeta → idp/client / idp/ratelimit (按网址认客户端: 取说明文档; 功能默认关着)
//	idp/store      → idp/account / idp/consent / idp/op (协议状态的存储合在一起、内存实现与契约测试)
//	idp/account    → 无                     (身份权威在最底层, 不知道任何人; 存储经 account.Store 注入)
//	idp/i18n、idp/keys、idp/client、idp/resource、idp/ratelimit、idp/rp、idp/securityheaders、idp/conformance → 无
//
// op 与 federation 是同一套 OIDC 概念的镜像两侧: op 发 code 给下游 (akasha 当
// Provider), federation 拿 code 找上游换 (akasha 当 Relying Party), 中间同为
// account 裁决身份。两者的衔接靠 idp.NewEngine 注入 op.CompleteAuthorize, 而非直接依赖。
//
// # 一次登录的完整路径
//
//	下游 → /authorize (校验后停车, 原请求塞进 next)
//	     → /login?next=... (选上游)
//	     → /federation/{p}/start (state/nonce/next 进签名 cookie) → 上游
//	     → /federation/{p}/callback (验 state → 换身份 → 裁决账号)
//	     → op.CompleteAuthorize (就地签 code, 不回跳 /authorize —— 无会话下会死循环)
//	       (需要同意的授权先去 /consent 让用户点允许, 再由同意页续跑)
//	     → 302 回下游 redirect_uri?code=...
//
// # 路由表 (这个进程对外的全部表面)
//
//	op 包 (协议, 机器读):
//	  GET  /.well-known/openid-configuration  发现文档 (RP 自动配置的入口)
//	  GET  /.well-known/oauth-authorization-server  同一份文档 (RFC 8414 的地址)
//	  GET  /jwks                              公钥集 (下游验签的数据源)
//	  GET  /authorize                         前信道: 校验后一律送去登录页
//	  POST /token                             后信道: code/refresh → 三 token
//	  GET  /userinfo                          Bearer 换用户资料 (实时状态)
//	  GET  /end_session                       RP 发起登出 (无状态可清, 只管送回)
//	  POST /revoke                            客户端作废自己的 refresh (RFC 7009)
//	server 包 (探针, K8s 读; 外壳挂的, 其余都由 engine.Register 挂):
//	  GET  /healthz                           存活: 不查任何依赖 (查了会导致误重启)
//	  GET  /readyz                            就绪: DB 可达 + 内核的检查项 (当前签名公钥在公布的公钥集里)
//	login 包 (柜台, 人读):
//	  GET  /       说明页 (这是中枢, 请从应用发起登录)
//	  GET  /login  上游登录入口 (无密码表单, 无注册, 无登出)
//	  GET  /privacy  隐私政策
//	consent 包 (同意, 人读):
//	  GET/POST /consent                        同意页 (允许 / 拒绝)
//	  GET  /account/authorized-apps            已授权的应用 (先经上游登录)
//	  POST /account/authorized-apps/revoke     撤销一个授权
//	federation 包 (上游往返):
//	  GET  /federation/{provider}/start     生成 state/nonce → 跳去上游
//	  GET  /federation/{provider}/callback  验 state → 换身份 → 交给 op 签 code
package main

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/config"
	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/telemetry"
	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

func main() {
	// 子命令 (见 subcommandList): 各自读需要的那几项配置, 不走下面的启动流程。
	// 不带参数才启动服务; 不认识的第一个参数打印用法并退出
	if code, serve := dispatch(os.Args[1:], os.Stdout, os.Stderr); !serve {
		os.Exit(code)
	}

	// ① 结构化日志。请求里的日志 (用带 ctx 的写法) 由 NewContextLogHandler 补上请求编号与来源地址
	// (有追踪时再补 trace_id / span_id)
	logHandler := server.NewContextLogHandler(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(slog.New(logHandler))
	slog.Info("akasha 启动", "version", version)

	// ② 配置
	settings, err := loadSettings()
	if err != nil {
		slog.Error("加载配置失败", "err", err)
		os.Exit(1)
	}
	cfg := settings.cfg
	if cfg.OperatorContactEmail == "" {
		slog.Warn("没有配置部署者的联系邮箱 (AKASHA_OPERATOR_CONTACT_EMAIL): 隐私页不显示「查询、更正、删除账号信息请发邮件至」那一句")
	}
	// 追踪: 没配 OTLP 端点时什么都不做 (不建导出器、不连任何地址)
	tracing, err := telemetry.Start(context.Background(), settings.tracing)
	if err != nil {
		slog.Error("初始化追踪失败", "err", err)
		os.Exit(1)
	}
	slog.Info("追踪", "enabled", tracing.Enabled())
	sourceLimits, clientLimiter, err := settings.rateLimits.build()
	if err != nil {
		slog.Error("初始化限流失败", "err", err)
		os.Exit(1)
	}

	// ③ 存储 — 七张表的唯一连接池, 后面所有 repository 共用这一个 *gorm.DB
	//    连接参数与日志策略见 storage 包 (装配蓝图不管那些细节)
	db, err := storage.OpenServiceMySQL(cfg.DBDSN, settings.dbLogLevel)
	if err != nil {
		slog.Error("连接数据库失败", "err", err)
		os.Exit(1)
	}

	// ③ 后半 – ⑥ 核对表结构、密钥、装配、路由 (见 assemble)
	service, err := assemble(settings, db, wiring{
		sourceLimits:  sourceLimits,
		clientLimiter: clientLimiter,
		trace:         tracing.Middleware,
	})
	if err != nil {
		logStartupFailure(err)
		os.Exit(1)
	}

	// ⑦ 后台 — auth_codes 与 refresh_tokens 只增不减, 过期行需要有人删;
	//    在用公钥集定期刷新 (数据库为准时, 别的实例登记的新公钥要能出现在本实例的 /jwks);
	//    启动时没取到的上游发现文档接着取 (有退避, 取到即停)。
	//    随进程生命周期: server.Run 返回后 cancel 触发, goroutine 自行退出。
	backgroundCtx, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()
	for _, run := range service.background {
		go run(backgroundCtx)
	}

	// ⑧ 运行 — 阻塞直到 SIGINT/SIGTERM, 然后 10s 窗口优雅关停 (让在途的 token 兑换跑完);
	//    之后限时把没发完的 span 送出 (退出码不受它影响)
	runErr := server.Run(cfg.Addr, service.handler, server.NewErrorLog(logHandler))
	flushCtx, cancelFlush := context.WithTimeout(context.Background(), telemetry.ShutdownTimeout)
	if err := tracing.Shutdown(flushCtx); err != nil {
		slog.Warn("关停时没能送出全部 span", "err", err)
	}
	cancelFlush()
	if runErr != nil {
		slog.Error("服务退出", "err", runErr)
		os.Exit(1)
	}
}

// wiring 装配时由调用方给、不来自配置的东西。
type wiring struct {
	// 按来源地址的限流 (交给全局中间件) 与按 client_id 的限流 (交给身份内核); 关掉限流时为零值
	sourceLimits  server.SourceLimits
	clientLimiter ratelimit.Limiter
	// trace 追踪的中间件; nil = 不追踪
	trace func(http.Handler) http.Handler
	// googleIssuer Google 上游的 issuer; 空 = federation.GoogleIssuer (测试换成假上游)
	googleIssuer string
	// clientMetadata 按网址认客户端时取说明文档的连接方式; 零值 = 只连公网地址、用系统根证书
	clientMetadata idp.ClientMetadataTransport
}

// app 装配好的服务。
type app struct {
	// handler 全部端点, 外面包好全局中间件
	handler http.Handler
	// background 随进程运行的后台任务, 各自阻塞到 ctx 取消
	background []func(ctx context.Context)
}

// startupError 启动的某一步失败: 那一步的日志 msg 与附加字段, 加上原因。
type startupError struct {
	msg   string
	attrs []any
	err   error
}

func (e *startupError) Error() string { return e.msg + ": " + e.err.Error() }
func (e *startupError) Unwrap() error { return e.err }

// failStartup 包装启动某一步的失败; attrs 是日志里排在 err 之前的字段。
func failStartup(msg string, err error, attrs ...any) error {
	return &startupError{msg: msg, attrs: attrs, err: err}
}

// logStartupFailure 按失败的那一步记一条错误日志: msg 与字段是那一步的, err 排在最后。
func logStartupFailure(err error) {
	var se *startupError
	if errors.As(err, &se) {
		slog.Error(se.msg, append(se.attrs, "err", se.err)...)
		return
	}
	slog.Error("启动失败", "err", err)
}

// assemble 由配置与连好的数据库装配出整个服务: 核对表结构版本、载入签名密钥与在用公钥集、
// 读客户端名单与资源登记、给出上游的说明, 交给身份内核 (idp.NewEngine) 装配各 feature, 再挂上健康探针与
// 全局中间件。返回的后台任务由调用方启动。任何一步失败都返回 *startupError (调用方据此记日志并退出)。
func assemble(settings *settings, db *gorm.DB, wire wiring) (*app, error) {
	cfg := settings.cfg

	//    表结构版本低于程序需要的 → 不启动 (迁移由人执行, 见 akasha migrate)
	schemaCtx, cancelSchema := context.WithTimeout(context.Background(), schemaCheckTimeout)
	err := storage.CheckSchemaVersion(schemaCtx, db)
	cancelSchema()
	if err != nil {
		return nil, failStartup("表结构版本核对未通过", err)
	}

	// ④ 签名密钥 — 整个信任链的锚点: 下游凭什么信 akasha 签的 token, 就凭这把私钥。
	//    当前公钥登记进 signing_keys 留作历史; 在用公钥集 (/jwks 输出、验签认的) 以哪里为准
	//    由 AKASHA_PUBLIC_KEY_SOURCE 选 (数据库 / 比对 / 挂载), 载入后缓存在进程内。
	//    私钥只活在内存与挂载文件里, 永不入库、不打日志 — 只打 kid 指纹便于排查验签问题。
	private, keySet, kid, err := openSigningKeys(settings, db)
	if err != nil {
		return nil, failStartup("初始化签名密钥失败", err)
	}
	slog.Info("签名密钥就绪", "kid", kid, "public_key_source", settings.keySource.String(),
		"published_kids", keySet.PublishedKids())

	// client: RP 注册表。谁能来要身份、能回跳到哪, 由它说了算 (开放重定向的唯一防线)。
	// 来源是随部署挂载的 yaml (clients 是配置不是状态, 变更走 git + 滚动重启);
	// 文件不合法在这里就炸 —— readiness 不过, 旧 pod 继续服务, 坏配置到不了线上。
	clientReg, err := client.NewRegistryFromFile(cfg.ClientsFile)
	if err != nil {
		return nil, failStartup("client 注册表加载失败", err, "path", cfg.ClientsFile)
	}

	// resource: 可以给哪些应用接口签访问令牌。与 clients 同一套 (随部署挂载、坏文件起不来);
	// 没配文件就一个都没有。sector 要指向登记过的客户端, 所以排在 clients 之后。
	resourceReg, err := loadResources(cfg.ResourcesFile, clientReg, settings.bundle)
	if err != nil {
		return nil, failStartup("资源登记加载失败", err, "path", cfg.ResourcesFile)
	}
	slog.Info("资源登记就绪", "resources", resourceReg.Size())

	// Google 上游 (akasha 当 RP 的那一侧): 外壳只给凭证与往返时限, 由身份内核构造 —— 往返状态用签名
	// cookie 保管, 密钥由 pairwise salt 派生 (不新增配置项); cookie 是否 Secure 跟着 issuer 走; 回跳目标的
	// 判据与身份内核的相同。构造不访问网络: 发现文档在下面有时限地取一次, 取不到也照常启动 —— 后台接着取 (见 ⑦)。
	google := federation.Google(cfg.GoogleClientID, cfg.GoogleClientSecret)
	google.FlowTTL = cfg.FederationTTL
	if wire.googleIssuer != "" {
		google.IssuerURL = wire.googleIssuer
	}

	// ⑤ 装配 — 身份内核按依赖方向建出协议核心、同意页、登录页与上游往返 (见 idp.NewEngine)。
	//    存储都是本服务的 GORM 实现; pairwise salt 同时是同意页等凭证的密钥派生源
	engine, err := idp.NewEngine(idp.Config{
		Issuer:     cfg.Issuer,
		SigningKey: private,
		PublicKeys: keySet,
		Secret:     cfg.PairwiseSalt,
		Accounts:   storage.NewAccountStore(db),
		Records:    storage.NewRecords(db),
		Clients:    clientReg,
		// 按网址认客户端 (默认关); 取文档的次数按来源地址 (与限流同一个算法) 与全体各限一道,
		// 不随 AKASHA_RATE_LIMIT_ENABLED 关掉 —— 它管的是本服务往外发请求, 不是别人往里来的量
		TrustedClientURLPrefixes: settings.clientMetadataPrefixes,
		ClientMetadataTransport:  wire.clientMetadata,
		SourceKey:                server.SourceKeyFromContext,
		MaxSourceKeys:            settings.rateLimits.maxKeys,
		Resources:                resourceReg,
		Upstreams:                []federation.OIDCUpstream{google},
		TTL:                      tokenTTLs(cfg),
		RefreshReuseGrace:        cfg.RefreshReuseGrace,
		// 按 client_id 限流 (核对 secret 之前); 关掉限流时为 nil
		ClientLimiter: wire.clientLimiter,
		DefaultLocale: cfg.DefaultLocale,
		Operator:      settings.operator,
		Logger:        slog.Default(),
	})
	if err != nil {
		var se *idp.SetupError
		if errors.As(err, &se) {
			if se.Upstream == google.Name {
				return nil, failStartup("初始化 Google 上游失败", se.Err)
			}
			return nil, failStartup(se.Step, se.Err)
		}
		return nil, err
	}
	if settings.clientMetadataPrefixes.Enabled() {
		slog.Info("按网址认客户端已开启", "trusted_prefixes", settings.clientMetadataPrefixes.Strings())
	}

	discoverCtx, cancelDiscover := context.WithTimeout(context.Background(), upstreamDiscoveryWait)
	if err := engine.DiscoverUpstream(discoverCtx, google.Name); err != nil {
		slog.Warn("启动时没取到 Google 的发现文档, 后台继续取; 在此之前用 Google 登录不可用", "err", err)
	}
	cancelDiscover()

	// 健康探针: liveness 不查任何依赖 (DB 挂掉时正确的反应是摘出负载均衡,
	// 而不是把所有 Pod 重启一遍); readiness 查 DB, 再加上身份内核的检查项 (签名公钥在公布的
	// 公钥集里; 上游是非必需项, 没就绪只在结果里标明)。server 包因此不认识数据库也不认识密钥。
	healthHandler := server.NewHealth(append([]server.Check{databaseCheck(db)}, readinessChecks(engine)...)...)

	// ⑥ 路由 — 身份内核挂上它的全部端点, 外壳挂健康探针
	mux := http.NewServeMux()
	engine.Register(mux)
	healthHandler.Register(mux)

	// 全局 middleware (顺序见 server.Wrap): 请求编号与来源地址 → 访问日志 → 安全头 → CORS
	// → 崩溃兜底 → 按来源地址限流 → 请求体上限 → 路由。每一条响应都经过它们, 包括 404、
	// 429 与崩溃兜底的 500。各协议端点归哪一类限流、放不放行跨源, 由它们的种类推出
	// (见 routePolicies); CORS 只对不依赖 cookie 的端点放行。
	handler := server.Wrap(mux, server.Options{
		Routes:      routePolicies(engine.Endpoints()),
		IssuerHTTPS: idp.IssuerIsHTTPS(cfg.Issuer),
		Proxy:       settings.proxy,
		Limits:      wire.sourceLimits,
		Trace:       wire.trace,
	})

	// ⑦ 的后台任务 (由调用方启动): 清理过期的一次性凭证、刷新在用公钥集、接着取上游的发现文档
	return &app{handler: handler, background: []func(ctx context.Context){engine.Run}}, nil
}

// openSigningKeys 读签名私钥, 把它的公钥登记进 signing_keys, 按 AKASHA_PUBLIC_KEY_SOURCE 载入在用公钥集。
// 返回私钥、在用公钥集与当前签名公钥的 kid。
func openSigningKeys(settings *settings, db *gorm.DB) (*rsa.PrivateKey, *keys.ActiveKeySet, string, error) {
	private, err := keys.LoadPrivateKey(settings.cfg.SigningKeyPath)
	if err != nil {
		return nil, nil, "", err
	}
	current, err := keys.NewPublicKey(&private.PublicKey)
	if err != nil {
		return nil, nil, "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), keySetupTimeout)
	defer cancel()
	keySet, err := keys.OpenPublicKeys(ctx, private, keys.Settings{
		AdditionalPublicKeysPath: settings.cfg.AdditionalPublicKeysFile,
		Source:                   settings.keySource,
		Registry:                 storage.NewSigningKeyStore(db),
	})
	if err != nil {
		return nil, nil, "", err
	}
	return private, keySet, current.Kid, nil
}

// schemaCheckTimeout 启动时核对表结构版本的时限 (两条只读查询)。
const schemaCheckTimeout = 10 * time.Second

// keySetupTimeout 启动时登记当前公钥与载入在用公钥集的总时限。
const keySetupTimeout = 15 * time.Second

// upstreamDiscoveryWait 启动时等上游发现文档的时限 (一次请求)。取不到不阻止启动。
const upstreamDiscoveryWait = 10 * time.Second

// loadResources 加载资源登记; path 为空 (没配) 时返回空登记。
// 启动与 validate-resources 子命令共用, 判据不会分叉。
func loadResources(path string, clients *client.Registry, bundle *i18n.Bundle) (*resource.Registry, error) {
	if path == "" {
		return resource.NewEmptyRegistry(), nil
	}
	reg, err := resource.NewRegistryFromFile(path, resource.LoadOptions{
		IsClient:  clients.Has,
		Languages: bundle.Supported(),
	})
	if errors.Is(err, resource.ErrNoResources) {
		// 库的说法不点名配置项; 这里换成本服务的那一项
		return nil, errEmptyResourcesFile
	}
	return reg, err
}

// errEmptyResourcesFile 资源文件一条都没有时的说明 (指明本服务的配置项)。
var errEmptyResourcesFile = errors.New("资源文件没有任何条目 —— 不需要资源时不配 AKASHA_RESOURCES_FILE 即可")

// runValidateResources validate-resources 子命令, 返回进程退出码。
func runValidateResources(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "用法: akasha validate-resources <resources.yaml> <clients.yaml>")
		return 2
	}
	clients, err := client.NewRegistryFromFile(args[1])
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	// 页面语言只用来判定 scope 说明的语言标签, 与默认语言无关
	bundle, err := i18n.NewBundle("en")
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	reg, err := loadResources(args[0], clients, bundle)
	if err != nil {
		fmt.Fprintf(stderr, "✗ %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "✓ %s 合法, %d 个资源\n", args[0], reg.Size())
	return 0
}

// settings 启动所需的全部配置, 加上几样由配置值推出、取值归别的包判定的东西。
type settings struct {
	cfg        *config.Config
	dbLogLevel storage.LogLevel
	bundle     *i18n.Bundle  // 页面文案, 默认语言是 cfg.DefaultLocale, 带部署者信息
	operator   i18n.Operator // 部署者的名称与联系邮箱 (页面上显示)
	keySource  keys.KeySetSource
	rateLimits rateLimitRules
	proxy      *server.TrustedProxy // nil = 来源地址就是连接的对端地址
	tracing    telemetry.Config     // 由标准 OTEL_* 判定; 零值 = 不启用
	// clientMetadataPrefixes 按网址认客户端的可信前缀; 零值 = 功能关着
	clientMetadataPrefixes clientmeta.TrustedPrefixes
}

// tokenTTLs 各种令牌的时长。取值范围归身份内核判定 (op.TTLConfig.Validate)。
func tokenTTLs(cfg *config.Config) op.TTLConfig {
	return op.TTLConfig{
		IDToken: cfg.IDTokenTTL, AccessToken: cfg.AccessTokenTTL, Refresh: cfg.RefreshTTL,
		AuthCode: cfg.AuthCodeTTL, RefreshMaxLifetime: cfg.RefreshMaxLifetime,
	}
}

// loadSettings 读取并校验启动所需的全部配置, 不连接任何外部依赖。
//
// 启动与 validate-config 子命令共用这一个函数, 两边的判据不会分叉。
// 数据库日志级别的取值归 storage 判定 (它知道 GORM 有哪些级别), 默认页面语言的
// 取值归 i18n 判定 (它知道支持哪些语言), 公钥集来源的取值归 keys 判定, 令牌的时长归身份内核判定, 限流规则归
// ratelimit 判定, 可信代理的请求头与网段归 server 判定, 所以在这里与 config 的校验接在
// 一起, 而不是让 config 另抄一份取值表。
func loadSettings() (*settings, error) {
	cfg, err := config.LoadConfig()
	if err != nil {
		return nil, err
	}
	if err := storage.CheckDSN(cfg.DBDSN); err != nil {
		return nil, fmt.Errorf("AKASHA_DB_DSN: %w", err)
	}
	if err := tokenTTLs(cfg).Validate(); err != nil {
		return nil, fmt.Errorf("令牌的时长不对 (AKASHA_ID_TOKEN_TTL、AKASHA_ACCESS_TOKEN_TTL、AKASHA_REFRESH_TTL、AKASHA_AUTH_CODE_TTL、AKASHA_REFRESH_MAX_LIFETIME): %w", err)
	}
	level, err := storage.ParseLogLevel(cfg.DBLogLevel)
	if err != nil {
		return nil, fmt.Errorf("AKASHA_DB_LOG_LEVEL: %w", err)
	}
	bundle, err := i18n.NewBundle(cfg.DefaultLocale)
	if err != nil {
		return nil, fmt.Errorf("AKASHA_DEFAULT_LOCALE: %w", err)
	}
	// 部署者的名称与联系邮箱进页面文案 (格式已由 config 校验); 没配的页面用不指名的说法
	operator := i18n.Operator{Name: cfg.OperatorName, ContactEmail: cfg.OperatorContactEmail}
	bundle = bundle.WithOperator(operator)
	keySource, err := keys.ParseKeySetSource(cfg.PublicKeySource)
	if err != nil {
		return nil, fmt.Errorf("AKASHA_PUBLIC_KEY_SOURCE: %w", err)
	}
	rateLimits, err := rateLimitRulesFrom(cfg.RateLimit)
	if err != nil {
		return nil, err
	}
	proxy, err := server.NewTrustedProxy(cfg.ProxyHeader, cfg.ProxyNetworks)
	if err != nil {
		return nil, fmt.Errorf("AKASHA_TRUSTED_PROXY_HEADER / AKASHA_TRUSTED_PROXY_NETWORKS: %w", err)
	}
	prefixes, err := clientmeta.ParseTrustedPrefixes(cfg.ClientMetadataPrefixes)
	if err != nil {
		return nil, fmt.Errorf("AKASHA_CLIENT_METADATA_TRUSTED_PREFIXES: %w", err)
	}
	if err := op.CheckRefreshReuseGrace(cfg.RefreshReuseGrace); err != nil {
		return nil, fmt.Errorf("AKASHA_REFRESH_REUSE_GRACE: %w", err)
	}
	tracing, err := telemetry.ConfigFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	return &settings{cfg: cfg, dbLogLevel: level, bundle: bundle, operator: operator, keySource: keySource,
		rateLimits: rateLimits, proxy: proxy, clientMetadataPrefixes: prefixes, tracing: tracing}, nil
}
