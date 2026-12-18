package idp

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/login"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// Engine 装配好的身份内核: 协议端点、同意页、登录页、上游往返, 以及它们的后台任务与就绪检查。
// 由 NewEngine 一次装配; 之后只读, 可并发使用。
type Engine struct {
	signer   *keys.Signer
	keySet   *keys.ActiveKeySet
	janitor  *op.Janitor
	upstream []federation.Provider

	// 各 feature 自己注册自己的端点
	handlers []interface{ Register(mux *http.ServeMux) }
	// safeNext 装配出的回跳目标判据 (测试核对它与 SafeNext 相同)
	safeNext func(next string) bool
}

// Endpoint 协议端点的路径与种类 (见 op.EndpointKind)。
type Endpoint = op.Endpoint

// ReadinessCheck 一项就绪检查。Optional 的没通过时实例照样就绪, 只在结果里标明 (只影响部分功能)。
type ReadinessCheck struct {
	Name     string
	Optional bool
	Probe    func(ctx context.Context) error
}

// SafeNext 上游登录之后可以回到的地方 (停车的授权请求、「已授权的应用」页): 构造上游时的
// 回跳目标判据用它 (见 Config.Upstreams)。
func SafeNext(next string) bool {
	return op.SafeLocalNext(next) || consent.IsAccountPageNext(next)
}

// NewEngine 校验配置并装配: 建出各 feature、解析页面模板。不访问网络, 不读写存储。
// 失败返回 *SetupError (说明是哪一步)。
func NewEngine(cfg Config) (*Engine, error) {
	if err := cfg.validate(); err != nil {
		return nil, setupFailed(stepConfig, err)
	}
	logger := cfg.Logger
	cookieSecure := issuerIsHTTPS(cfg.Issuer)

	bundle, err := i18n.NewBundle(cfg.DefaultLocale)
	if err != nil {
		return nil, setupFailed("初始化界面文案失败", err)
	}
	bundle = bundle.WithOperator(cfg.Operator).WithLogger(logger)

	// 签名与验签: 在用公钥集没给时只有签名私钥的公钥 (不登记、不读存储)
	keySet := cfg.PublicKeys
	if keySet == nil {
		if keySet, err = keys.OpenSigningKeyOnly(cfg.SigningKey, logger); err != nil {
			return nil, setupFailed("初始化签名密钥失败", err)
		}
	}
	signer, err := keys.NewSigner(cfg.SigningKey)
	if err != nil {
		return nil, setupFailed("初始化签名密钥失败", err)
	}
	verifier, err := keys.NewVerifier(&cfg.SigningKey.PublicKey, keySet)
	if err != nil {
		return nil, setupFailed("初始化签名密钥失败", err)
	}

	// account: 身份权威。存储给 op 直连 (签 token 时取用户 claims), Service 给 federation (上游身份裁决 + 建号)
	accountSvc := account.NewService(cfg.Accounts, account.WithLogger(logger))

	// op: 协议核心。Records 同时充当授权记录与 pairwise 映射两种存储
	opSvc := op.NewService(cfg.Records, cfg.Records, signer, cfg.Accounts, cfg.Issuer, cfg.Secret, cfg.TTL, op.WithLogger(logger))

	// consent: 同意记录与同意页的凭证 (Gate) 先建, 协议核心与同意页都要用它;
	// 凭证 cookie 的密钥由 Secret 派生, Secure 跟着 issuer 走
	consentGate, err := consent.NewGate(cfg.Records, cfg.Secret, cookieSecure)
	if err != nil {
		return nil, setupFailed("初始化同意页失败", err)
	}

	// 按网址认客户端 (默认关): 授权请求经 frontClients 认客户端, 认不出时可能去取说明文档;
	// 换令牌、撤销与只要名字的地方经 backClients, 不取文档
	frontClients, backClients, err := newClientDirectories(cfg, logger)
	if err != nil {
		return nil, setupFailed("初始化按网址认客户端失败", err)
	}
	// 只能在本站显示给人看的提示页, 协议核心与联邦流程共用这一份
	noticePages, err := consent.NewNoticePages(bundle)
	if err != nil {
		return nil, setupFailed("初始化提示页失败", err)
	}

	opHandler, err := op.NewHandler(op.HandlerDeps{
		Service:                 opSvc,
		Clients:                 frontClients,
		BackChannelClients:      backClients,
		ClientMetadataDocuments: cfg.TrustedClientURLPrefixes.Enabled(),
		Pages:                   noticePages,
		Resources:               cfg.Resources,
		JWKS:                    keySet,
		Verifier:                verifier,
		Consent:                 consentGate,
		Issuer:                  cfg.Issuer,
		UILocales:               bundle.Supported(),
		ClientLimiter:           cfg.ClientLimiter,
		Login: op.LoginLinks{
			Resume:        resumeAtLogin,
			InternalError: login.PageURL("", login.ReasonInternal),
		},
		Logger: logger,
	})
	if err != nil {
		return nil, setupFailed("初始化协议端点失败", err)
	}
	// 同意页与「已授权的应用」页: op 的能力经 bridge 注入 (consent 不依赖 op);
	// 撤销时作废令牌的是授权记录存储
	consentHandler, err := consent.NewHandler(consent.Deps{
		Gate:   consentGate,
		Bundle: bundle,
		OP: consent.OPBridge{
			Describe: opHandler.DescribeAuthorize,
			Approve:  opHandler.ApproveAuthorize,
			Deny:     opHandler.DenyAuthorize,
		},
		Lookup:       opHandler,
		Grants:       cfg.Records,
		PairwiseSalt: cfg.Secret,
		CookieSecure: cookieSecure,
		Login: consent.LoginLinks{
			Resume:        resumeAtLogin,
			InternalError: login.PageURL("", login.ReasonInternal),
			Banned:        login.PageURL("", login.ReasonBanned),
		},
		Logger: logger,
	})
	if err != nil {
		return nil, setupFailed("初始化同意页失败", err)
	}
	// 上游认证之后可以去的两类地方: 停车的授权请求 (op), 「已授权的应用」页 (consent)。
	// 各自认自己的 next; 登录页与联邦流程用合成后的判据 (与 SafeNext 相同)
	afterSignIn := federation.CombineBridges(login.PageURL,
		federation.OPBridge{
			Complete: opHandler.CompleteAuthorize,
			Deny:     opHandler.DenyAuthorize,
			SafeNext: op.SafeLocalNext,
		},
		federation.OPBridge{
			Complete: consentHandler.CompleteSignIn,
			Deny:     consentHandler.DenySignIn,
			SafeNext: consent.IsAccountPageNext,
		},
	)
	providerRegistry := federation.NewRegistry(cfg.Upstreams...)

	// login 的构造会解析 embed 模板 — 模板语法错误在启动时暴露, 而不是等用户点登录才 500
	loginHandler, err := login.NewHandler(login.Deps{
		Bundle:     bundle,
		Providers:  providerRegistry.Names(),
		SafeNext:   afterSignIn.SafeNext,
		ClientName: opHandler.ClientNameFromNext,
		UILocales:  op.UILocalesFromNext,
		StartURL:   federation.StartURL,
		// 说明页底部链到「已授权的应用」页 (地址归 consent)
		AuthorizedAppsURL: consent.AccountPageURL(),
	})
	if err != nil {
		return nil, setupFailed("初始化登录页失败", err)
	}
	fedHandler, err := federation.NewHandler(federation.Deps{
		Registry: providerRegistry, Accounts: accountSvc, OP: afterSignIn,
		LoginURL: login.PageURL, AuthenticatedURL: login.AuthenticatedURL(),
		Pages:  noticePages,
		Logger: logger,
	})
	if err != nil {
		return nil, setupFailed("初始化联邦端点失败", err)
	}

	return &Engine{
		signer:   signer,
		keySet:   keySet,
		janitor:  op.NewJanitor(cfg.Records, op.WithLogger(logger)),
		upstream: append([]federation.Provider(nil), cfg.Upstreams...),
		handlers: []interface{ Register(mux *http.ServeMux) }{opHandler, consentHandler, loginHandler, fedHandler},
		safeNext: afterSignIn.SafeNext,
	}, nil
}

// Register 把全部端点挂到 mux 上 (协议端点、同意页与「已授权的应用」页、登录页与说明页、上游往返)。
func (e *Engine) Register(mux *http.ServeMux) {
	for _, h := range e.handlers {
		h.Register(mux)
	}
}

// Endpoints 协议端点的路径与种类。宿主据此给全局中间件配限流类别与跨源放行; 没列的路径
// (登录页、同意页、上游往返) 都是浏览器顶级导航。
func (e *Engine) Endpoints() []Endpoint { return op.Endpoints() }

// discoverer 后台取发现文档的上游 (federation.OIDCProvider)。
type discoverer interface {
	RunDiscovery(ctx context.Context)
}

// Run 后台任务, 阻塞到 ctx 取消且全部任务退出: 定期删除过期的一次性凭证; 定期刷新在用公钥集;
// 还没取到发现文档的上游接着取 (有退避, 取到即停)。
func (e *Engine) Run(ctx context.Context) {
	tasks := []func(context.Context){e.janitor.Run, e.keySet.RunRefresh}
	for _, p := range e.upstream {
		if d, ok := p.(discoverer); ok {
			tasks = append(tasks, d.RunDiscovery)
		}
	}
	var wg sync.WaitGroup
	for _, run := range tasks {
		wg.Go(func() { run(ctx) })
	}
	wg.Wait()
}

// Readiness 就绪检查项: 当前签名公钥在公布的公钥集里; 各上游现在能不能用 (非必需项:
// 上游没就绪只影响用它登录, /token、/jwks、/userinfo 不依赖它)。
func (e *Engine) Readiness() []ReadinessCheck {
	checks := []ReadinessCheck{signingKeyCheck(e.signer.Kid(), e.keySet)}
	for _, p := range e.upstream {
		checks = append(checks, ReadinessCheck{Name: "upstream-" + p.Name(), Optional: true, Probe: func(context.Context) error {
			return p.Ready()
		}})
	}
	return checks
}

// publishedKeys 在用公钥集里查得到哪些 kid (keys.ActiveKeySet)。
type publishedKeys interface {
	Publishes(kid string) bool
}

var errSigningKeyNotPublished = errors.New("当前签名公钥不在公布的公钥集里, 签出的令牌下游验不过")

// signingKeyCheck 就绪检查: 当前签名私钥的公钥在公布的公钥集 (/jwks) 里。
//
// 不在 = 本实例签出的每一张令牌下游都验不过 —— 例如以数据库为准时, 这把公钥在
// signing_keys 里被标成了停用, 刷新后它就从 /jwks 消失了。这样的实例不该接流量。
func signingKeyCheck(kid string, keys publishedKeys) ReadinessCheck {
	return ReadinessCheck{Name: "signing-key", Probe: func(context.Context) error {
		if !keys.Publishes(kid) {
			return errSigningKeyNotPublished
		}
		return nil
	}}
}

// resumeAtLogin 带着停车的请求 (或要回到的页面) 去登录页。登录页的地址只由 login 生成,
// op、consent、federation 都经注入拿到它 (它们不依赖 login)。
func resumeAtLogin(next string) string { return login.PageURL(next, "") }

// issuerIsHTTPS cookie 是否只走 https: 跟着 issuer 的协议。
func issuerIsHTTPS(issuer string) bool { return strings.HasPrefix(issuer, "https://") }

// newClientDirectories 客户端登记的两种视图: 前信道 (授权请求) 与后信道 (换令牌、撤销等)。
//
// 没列可信前缀时两者都只是固定名单, 与不支持按网址认时完全相同。列了时, 两者都先查固定
// 名单, 认不出再按网址认: 前信道会去取说明文档, 后信道只按前缀认、不取文档。取文档的次数
// 按来源与全体各限一道 —— 它管的是本服务往外发请求, 不是别人往里来的量。
func newClientDirectories(cfg Config, logger *slog.Logger) (front, back client.Directory, err error) {
	if !cfg.TrustedClientURLPrefixes.Enabled() {
		return cfg.Clients, cfg.Clients, nil
	}
	byURL, err := clientmeta.NewDirectory(clientmeta.Options{
		Prefixes:      cfg.TrustedClientURLPrefixes,
		SourceKey:     cfg.SourceKey,
		MaxSourceKeys: cfg.MaxSourceKeys,
		Dial:          cfg.ClientMetadataTransport.Dial,
		RootCAs:       cfg.ClientMetadataTransport.RootCAs,
		Logger:        logger,
	})
	if err != nil {
		return nil, nil, err
	}
	return client.Chain{cfg.Clients, byURL}, client.Chain{cfg.Clients, byURL.Offline()}, nil
}
