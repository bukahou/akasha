package idp

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/internal/background"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/login"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// Engine 装配好的身份内核: 协议端点、同意页、登录页、上游往返, 以及它们的后台任务与就绪检查。
// 由 NewEngine 一次装配; 之后只读, 可并发使用。
type Engine struct {
	// signer 签令牌的一方。协议核心只经 op.ClaimsSigner 用它: 以后要不重启换签名私钥,
	// 在这个接口后面换实现即可
	signer   signingKey
	keySet   *keys.ActiveKeySet
	janitor  *op.Janitor
	upstream []federation.Provider
	mount    string

	// 各 feature 自己注册自己的端点
	handlers []interface{ Register(mux *http.ServeMux) }
	// safeNext 装配出的回跳目标判据 (测试核对托管形的它与 SafeNext 相同)
	safeNext func(next string) bool

	// 内置形的入口要用的 (见 embed.go)
	embedded bool
	handles  *handleSealer
	// parked 内置形的上游往返: next 里的句柄另放 cookie (见 parkedcookie.go)
	parked  *parkedCookies
	op      *op.Handler
	consent *consent.Gate
	lookup  consent.Lookup
	grants  consent.GrantRevoker
	logger  *slog.Logger
	events  audit.Observer
	// taskRestart 后台任务 panic 之后的重启退避 (零值 = 默认; 测试里改小)
	taskRestart background.Backoff
	// acct 内置形里与账号有关的入口 (绑定、解绑、注销; 见 accountside.go); 托管形为 nil
	acct *accountSide
}

// signingKey 当前签名私钥: 签令牌, 并报出它的 kid (就绪检查核对它在公布的公钥集里)。
type signingKey interface {
	op.ClaimsSigner
	Kid() string
}

// Endpoint 协议端点的路径与种类 (见 op.EndpointKind)。
type Endpoint = op.Endpoint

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
	cookieSecure := IssuerIsHTTPS(cfg.Issuer)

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
	// 签名用的这把不在公布的里面, 签出的令牌下游都验不过: 不启动; 之后的刷新也不许把它刷没
	if err := keySet.RequirePublished(signer.Kid()); err != nil {
		return nil, setupFailed("初始化签名密钥失败", err)
	}
	verifier, err := keys.NewVerifier(&cfg.SigningKey.PublicKey, keySet)
	if err != nil {
		return nil, setupFailed("初始化签名密钥失败", err)
	}

	// account: 身份权威。存储给 op 直连 (签 token 时取用户 claims), Service 给 federation (上游身份裁决 + 建号)
	accountOpts := []account.ServiceOption{account.WithLogger(logger), account.WithPolicy(cfg.AccountPolicy)}
	if cfg.Tombstones != nil {
		accountOpts = append(accountOpts, account.WithTombstones(cfg.Tombstones))
	}
	accountSvc := account.NewService(cfg.Accounts, accountOpts...)

	// op: 协议核心。Records 同时充当授权记录与 pairwise 映射两种存储
	reuse, err := op.NewRefreshReuse(cfg.RefreshReuseGrace, deriveKey(cfg.Secret, refreshReuseInfo))
	if err != nil {
		return nil, setupFailed(stepConfig, err)
	}
	opSvc := op.NewService(cfg.Records, cfg.Records, signer, cfg.Accounts, cfg.Issuer, cfg.Secret, cfg.TTL,
		op.WithLogger(logger), op.WithRefreshReuse(reuse), op.WithEvents(cfg.Events))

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

	e := &Engine{
		signer:   signer,
		keySet:   keySet,
		janitor:  op.NewJanitor(cfg.Records, cfg.TTL.RefreshMaxLifetime, op.WithLogger(logger)),
		mount:    cfg.Mount,
		consent:  consentGate,
		logger:   logger,
		events:   cfg.Events,
		embedded: cfg.SignIn.embedded(),
	}
	// 停车之后把人送去哪: 托管形是库的登录页; 内置形是应用的页面, 带着签过名的请求句柄
	loginLinks := op.LoginLinks{Resume: resumeAtLogin, InternalError: login.PageURL("", login.ReasonInternal)}
	if e.embedded {
		e.handles = newHandleSealer(cfg.Secret, cfg.SignIn.RequestTTL)
		resume := func(next string) string { return cfg.SignIn.ResumeURL(e.handles.sealParked(next)) }
		// 内置形里协议核心不经 HTTP 续跑 (不调 CompleteAuthorize), 出了内部错误的去处只是占位
		loginLinks = op.LoginLinks{Resume: resume, InternalError: resume("")}
	}

	var endSession op.EndSessionHook
	if hook := cfg.SignIn.EndSession; hook != nil && e.embedded {
		endSession = func(w http.ResponseWriter, r *http.Request, userID account.UserID, clientID string) error {
			return hook(w, r, EndSessionRequest{UserID: userID, ClientID: clientID})
		}
	}
	opHandler, err := op.NewHandler(op.HandlerDeps{
		EndSession:              endSession,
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
		Mount:                   cfg.Mount,
		UILocales:               bundle.Supported(),
		ClientLimiter:           cfg.ClientLimiter,
		Login:                   loginLinks,
		Logger:                  logger,
		Events:                  cfg.Events,
	})
	if err != nil {
		return nil, setupFailed("初始化协议端点失败", err)
	}
	e.op = opHandler
	e.lookup = opHandler
	e.grants = cfg.Records

	if e.embedded {
		err = e.assembleEmbedded(cfg, accountSvc, noticePages)
	} else {
		err = e.assembleHosted(cfg, bundle, accountSvc, consentGate, noticePages, cookieSecure)
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

// assembleHosted 托管形: 库的同意页、「已授权的应用」页、登录页与说明页, 上游往返回来后库自己续跑。
func (e *Engine) assembleHosted(cfg Config, bundle *i18n.Bundle, accountSvc *account.Service, consentGate *consent.Gate,
	noticePages *consent.NoticePages, cookieSecure bool) error {
	logger := cfg.Logger
	// 同意页与「已授权的应用」页: op 的能力经 bridge 注入 (consent 不依赖 op);
	// 撤销时作废令牌的是授权记录存储
	consentHandler, err := consent.NewHandler(consent.Deps{
		Gate:   consentGate,
		Bundle: bundle,
		OP: consent.OPBridge{
			Describe: e.op.DescribeAuthorize,
			Approve:  e.op.ApproveAuthorize,
			Deny:     e.op.DenyAuthorize,
		},
		Lookup:       e.op,
		Grants:       cfg.Records,
		PairwiseSalt: cfg.Secret,
		CookieSecure: cookieSecure,
		Login: consent.LoginLinks{
			Resume:        resumeAtLogin,
			InternalError: login.PageURL("", login.ReasonInternal),
			Banned:        login.PageURL("", login.ReasonBanned),
		},
		Logger: logger,
		Events: cfg.Events,
	})
	if err != nil {
		return setupFailed("初始化同意页失败", err)
	}
	// 上游认证之后可以去的两类地方: 停车的授权请求 (op), 「已授权的应用」页 (consent)。
	// 各自认自己的 next; 登录页与联邦流程用合成后的判据 (与 SafeNext 相同)
	afterSignIn := federation.CombineBridges(login.PageURL,
		federation.OPBridge{
			Complete: e.op.CompleteAuthorize,
			Deny:     e.op.DenyAuthorize,
			SafeNext: op.SafeLocalNext,
		},
		federation.OPBridge{
			Complete: consentHandler.CompleteSignIn,
			Deny:     consentHandler.DenySignIn,
			SafeNext: consent.IsAccountPageNext,
		},
	)
	providerRegistry, err := e.buildUpstreams(cfg, afterSignIn.SafeNext)
	if err != nil {
		return err
	}

	// login 的构造会解析 embed 模板 — 模板语法错误在启动时暴露, 而不是等用户点登录才 500
	loginHandler, err := login.NewHandler(login.Deps{
		Bundle:     bundle,
		Providers:  providerRegistry.Names(),
		SafeNext:   afterSignIn.SafeNext,
		ClientName: e.op.ClientNameFromNext,
		UILocales:  op.UILocalesFromNext,
		StartURL:   federation.StartURL,
		// 说明页底部链到「已授权的应用」页 (地址归 consent)
		AuthorizedAppsURL: consent.AccountPageURL(),
	})
	if err != nil {
		return setupFailed("初始化登录页失败", err)
	}
	fedHandler, err := federation.NewHandler(federation.Deps{
		Registry: providerRegistry, Accounts: accountSvc, OP: afterSignIn,
		LoginURL: login.PageURL, AuthenticatedURL: login.AuthenticatedURL(),
		Pages:  noticePages,
		Logger: logger,
		Events: cfg.Events,
	})
	if err != nil {
		return setupFailed("初始化联邦端点失败", err)
	}
	e.handlers = []interface{ Register(mux *http.ServeMux) }{e.op, consentHandler, loginHandler, fedHandler}
	e.safeNext = afterSignIn.SafeNext
	return nil
}

// assembleEmbedded 内置形: 只有协议端点与上游往返; 确认身份、问同意、登录状态都归应用。
func (e *Engine) assembleEmbedded(cfg Config, accountSvc *account.Service, noticePages *consent.NoticePages) error {
	safeNext := cfg.SignIn.SafeNext
	if safeNext == nil {
		safeNext = rp.DefaultSafeNext
	}
	// 上游往返的状态里: 带意图的往返 (BeginLink、BeginReauth) 的 next 带标记, 其余部分照应用的判据; 登录入口不放行带标记的
	providerRegistry, err := e.buildUpstreams(cfg, func(next string) bool {
		if _, rest, marked := cutIntentNext(next); marked {
			return rest == "" || safeNext(rest)
		}
		return safeNext(next)
	})
	if err != nil {
		return err
	}
	e.parked = newParkedCookies(e.handles, cfg.Upstreams, cfg.Mount, IssuerIsHTTPS(cfg.Issuer))
	e.acct = newAccountSide(cfg, e.upstream, noticePages.SignInFailed)
	fedHandler, err := federation.NewHandler(federation.Deps{
		Registry: providerRegistry, Accounts: accountSvc,
		OP: federation.OPBridge{SafeNext: func(next string) bool {
			_, _, marked := cutIntentNext(next)
			return !marked && safeNext(next)
		}},
		Pages: noticePages,
		Host: &federation.HostHooks{
			AfterUpstream:  cfg.SignIn.AfterUpstream,
			UpstreamFailed: e.withParkedHandle(cfg.SignIn.UpstreamFailed),
			FailedPage:     noticePages.SignInFailed,
			PackNext:       e.parked.pack,
			UnpackNext:     e.parked.unpack,
			Intent:         e.acct.handleIntent,
		},
		Logger: cfg.Logger,
		Mount:  cfg.Mount,
		Events: cfg.Events,
	})
	if err != nil {
		return setupFailed("初始化联邦端点失败", err)
	}
	e.handlers = []interface{ Register(mux *http.ServeMux) }{e.op, fedHandler}
	e.safeNext = safeNext
	return nil
}

// Register 把全部端点挂到 mux 上 (协议端点、同意页与「已授权的应用」页、登录页、说明页与隐私页、上游往返)。
func (e *Engine) Register(mux *http.ServeMux) {
	for _, h := range e.handlers {
		h.Register(mux)
	}
}

// Endpoints 协议端点的路径 (带上 Mount) 与种类。宿主据此给全局中间件配限流类别与跨源放行; 没列的路径
// (登录页、同意页、上游往返) 都是浏览器顶级导航。
func (e *Engine) Endpoints() []Endpoint { return op.EndpointsAt(e.mount) }

// Run 后台任务, 阻塞到 ctx 取消且全部任务退出: 定期删除过期的一次性凭证; 定期刷新在用公钥集;
// 各上游取发现文档 (取到之前有退避地重试, 之后定期重取)。每个任务 panic 时拦下、记日志与事件、退避之后重启 (background.Supervisor):
// 任务会调宿主给的实现 (Records 等), 那里的 panic 不能带倒宿主进程。重启不设次数上限; 事件 engine.task_panicked
// 算降级 (日志里带调用栈), 宿主要对它告警: 拦下之后宿主实现里的状态 (没释放的锁等) 不可知。
func (e *Engine) Run(ctx context.Context) {
	tasks := []background.Task{{Name: taskJanitor, Run: e.janitor.Run}, {Name: taskPublicKeys, Run: e.keySet.RunRefresh}}
	tasks = append(tasks, background.UpstreamDiscoveryTasks(e.upstream)...)
	background.Supervisor{Logger: e.logger, Events: e.events, Backoff: e.taskRestart}.RunAll(ctx, tasks)
}

// resumeAtLogin 带着停车的请求 (或要回到的页面) 去登录页。登录页的地址只由 login 生成,
// op、consent、federation 都经注入拿到它 (它们不依赖 login)。
func resumeAtLogin(next string) string { return login.PageURL(next, "") }

// IssuerIsHTTPS issuer 是否 https (同 federation.OriginIsHTTPS) —— 判断「是否走 https」的唯一出处: 库里各个 cookie 的
// Secure 由它决定, 只认小写的 https:// (NewEngine 拒绝别的写法, 所以两者一致),
// 宿主的 HSTS 等也该用它, 而不是各自另配一个开关 (两个开关就可能一个开一个关, 而 issuer 本身已经说明了
// 对外是不是 https)。判断看 issuer 而非请求本身: 在终止 TLS 的反向代理后面, 到达进程的请求永远是
// 明文 HTTP (r.TLS 恒为 nil)。
func IssuerIsHTTPS(issuer string) bool { return federation.OriginIsHTTPS(issuer) }

// log nil 时取写日志那一刻的 slog.Default() (进程换了默认 logger 也跟得上)。
func (e *Engine) log() *slog.Logger {
	if e.logger == nil {
		return slog.Default()
	}
	return e.logger
}
