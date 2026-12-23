package sociallogin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/internal/background"
	"github.com/bukahou/akasha/pkg/idp/internal/readiness"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// Config 第三方登录入口的全部输入。库不读环境变量: 值从哪来由调用方决定。
type Config struct {
	// PublicURL 应用对外的根地址 (绝对地址, 不带路径; 规则见 federation.CheckOrigin)。给上游登记的回调地址由它推出:
	// <PublicURL><Mount>/federation/<上游名>/callback (federation.CallbackURLAt)。以 https:// 开头时往返 cookie 只走 https
	PublicURL string
	// Mount 端点的路径前缀 (如 "/auth"; 规则见 federation.ValidMount); 空串 = 根。往返 cookie 的 Path 默认是
	// <Mount>/federation/ (只随这两个端点发送)
	Mount string
	// Secret 至少 MinSecretBytes 字节: 往返状态 cookie 的密钥派生源 (经 HKDF)。用一个只给它的随机值
	Secret string
	// Upstreams 上游 (federation.Google(...), 或任意标准 OIDC 的 federation.OIDCUpstream); 至少一个, 名字不重复。
	// 上游由库构造, 不访问网络 —— 发现文档由 Run 在后台取 (或 DiscoverUpstream), 取到之前这个上游暂不可用
	Upstreams []federation.OIDCUpstream

	// Accounts 第三方账号的存储: 用户 + 上游身份 (account.Store; 契约见 account/accounttest)。
	// 与本地注册入口 (localaccount) 共用一张用户表时, 它只该看得见第三方账号 (本地注册入口的读取只看本地账号)。
	// 只有 ExistsUsername 例外: 给第三方账号起用户名的应用, 它要查到所有会撞唯一约束的行, 包括本地账号的用户名 ——
	// 查漏了, 起出来的名字每次都撞约束, 这个人永远登录不进来
	Accounts account.Store
	// Policy 用户名怎么起、新的上游身份准不准建号 (Admit 返回 false → Failed 收到 not_admitted, 什么都不建)、
	// 登录成功的通知。零值 = 都准、不通知、不起用户名 (Username 为 nil = account.NoUsername: 应用多半显示用户名,
	// 而库起的名字取自邮箱前缀, 会让别人看到)。要库起名就给 account.GenerateUsername
	Policy account.Policy
	// SafeNext 登录之后能回到哪里; nil = rp.DefaultSafeNext (只认本站路径)。过不了的 next 被丢掉 (成功时 Next 为空串)
	SafeNext func(next string) bool

	// AfterSignIn 必填: 上游登录成功、账号可用之后调。应用建自己的登录会话 (记下 s.User.ID 与 s.At), 再把浏览器
	// 送回 s.Next (空串时送回应用的默认页)。s.Created = 这次新建了账号, 只用来提示与通知; 给不给会话看应用自己记的状态
	// (见包注释「批不批准」)
	AfterSignIn func(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn)
	// Failed 必填: 没成功时调 (f.Reason 是 federation.Reason* 之一: cancelled、state、upstream、unavailable、banned、
	// not_admitted、internal)。应用自己画提示; f.Next 还拿得到时可以让用户重试。f.Handle 与 f.Intent 在这个入口里恒为空
	Failed func(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure)
	// Pages 可选: 不认识的上游名 (404)、出发时服务器出错 (500) 的页面; nil = 纯文本
	Pages federation.Pages

	// Deletion 注销; 零值 = DeleteAccount / AdminDeleteAccount 回 ErrNotConfigured
	Deletion DeletionConfig

	// Events 事件通知 (upstream.signed_in、upstream.failed、account.deletion_started、account.deleted、account.deletion_failed、
	// engine.task_panicked; 见 audit 包):
	// 同步调用, 要尽快返回; nil = 不通知
	Events audit.Observer
	// Logger 入口里全部日志写进它; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
}

// MinSecretBytes Config.Secret 的最小长度: 往返状态 cookie 的密钥由它派生, 派生源至少与 HMAC-SHA256 的输出等长才不削弱它。
const MinSecretBytes = 32

// DeletionConfig 注销 (DeleteAccount、AdminDeleteAccount) 要的。
type DeletionConfig struct {
	// Eraser 应用实现: 停用 (MarkDeleting, 之后这个账号 Enabled 恒为 false) 与删用户 (用户行 + 它的上游身份, 一个事务)。
	// 两个方法都要幂等 (契约: account/accounttest.RunEraser)。Accounts 用现成的 store/sqlstore 时直接交它的 Accounts。
	// 给了它就开注销
	Eraser account.Eraser
	// ReauthWindow 自助注销要的「刚登录过」: SignedIn.At 到现在不超过它; 0 = DefaultReauthWindow。只在给了 Eraser 时有意义
	ReauthWindow time.Duration
}

// DefaultReauthWindow 自助注销默认要的「刚登录过」: 登录到现在不超过 10 分钟。
const DefaultReauthWindow = 10 * time.Minute

// SignedIn 应用会话里记着的: 哪个账号 (UpstreamSignIn.User.ID)、这次登录完成的时刻 (UpstreamSignIn.At)。
type SignedIn struct {
	UserID account.UserID
	At     time.Time
}

// ReadinessCheck 一项就绪检查 (Name、Optional、Probe); 与身份内核 Engine 的就绪检查项是同一个类型。
type ReadinessCheck = readiness.Check

// 入口的错误。
var (
	// ErrNotConfigured 这个入口要的配置没给 (错误里写着缺哪一样)
	ErrNotConfigured = errors.New("第三方登录入口没有配置这个入口要的东西")
	// ErrReauthenticate 登录太久之前了 (或登录时刻不可信): 让用户再点一次登录按钮, 拿新的 SignedIn.At 再调
	ErrReauthenticate = errors.New("登录太久之前了: 让用户再登录一次")
	// ErrUnknownUpstream 没有这个名字的上游
	ErrUnknownUpstream = federation.ErrUnknownUpstream
	// ErrUpstreamUnavailable 上游暂不可用 (还没取到它的发现文档; 就绪检查项的 Probe 返回它), 稍后重试
	ErrUpstreamUnavailable = federation.ErrUpstreamUnavailable
)

// SocialLogin 装配好的第三方登录入口: 两个端点 (出发、回调)、按钮地址、后台取发现文档、就绪检查、注销。
// 不签发任何令牌, 不保存登录状态 (会话归应用)。由 NewSocialLogin 一次装配; 之后只读, 可并发使用。
type SocialLogin struct {
	mount     string
	safeNext  func(next string) bool
	providers []federation.Provider
	names     []string
	handler   *federation.Handler

	eraser account.Eraser
	window time.Duration

	logger *slog.Logger
	events audit.Observer
	// taskRestart 后台任务 panic 之后的重启退避 (零值 = 默认; 测试里改小)
	taskRestart background.Backoff
	now         func() time.Time
}

// NewSocialLogin 校验配置并装配: 按说明构造上游 (不访问网络; 发现文档由 Run 在后台取)。
// 失败返回 *SetupError (说明是哪一步、哪个上游)。
func NewSocialLogin(cfg Config) (*SocialLogin, error) {
	if err := cfg.validate(); err != nil {
		return nil, &SetupError{Step: stepConfig, Err: err}
	}
	safeNext := cfg.SafeNext
	if safeNext == nil {
		safeNext = rp.DefaultSafeNext
	}
	providers, registry, err := federation.BuildUpstreams(cfg.Upstreams, federation.HostSettings{
		Issuer:       cfg.PublicURL,
		Mount:        cfg.Mount,
		CookieSecret: cfg.Secret,
		CookieSecure: federation.OriginIsHTTPS(cfg.PublicURL),
		SafeNext:     safeNext,
		Logger:       cfg.Logger,
	})
	if err != nil {
		var ue *federation.UpstreamSetupError
		if errors.As(err, &ue) {
			return nil, &SetupError{Step: stepUpstream, Upstream: ue.Upstream, Err: ue.Err}
		}
		return nil, &SetupError{Step: stepUpstream, Err: err}
	}
	// 身份裁决、建号、准入、资料刷新、用户名都在 account; 本入口只走往返, 结果交给应用
	policy := cfg.Policy
	if policy.Username == nil {
		policy.Username = account.NoUsername
	}
	accounts := account.NewService(cfg.Accounts, account.WithLogger(cfg.Logger), account.WithPolicy(policy))
	handler, err := federation.NewHandler(federation.Deps{
		Registry: registry,
		Accounts: accounts,
		OP:       federation.OPBridge{SafeNext: safeNext},
		Pages:    cfg.Pages,
		Host:     &federation.HostHooks{AfterUpstreamSignIn: cfg.AfterSignIn, UpstreamFailed: cfg.Failed},
		Logger:   cfg.Logger,
		Mount:    cfg.Mount,
		Events:   cfg.Events,
	})
	if err != nil {
		return nil, &SetupError{Step: stepHandler, Err: err}
	}
	window := cfg.Deletion.ReauthWindow
	if window == 0 {
		window = DefaultReauthWindow
	}
	s := &SocialLogin{
		mount: cfg.Mount, safeNext: safeNext, providers: providers, names: registry.Names(), handler: handler,
		eraser: cfg.Deletion.Eraser, window: window, logger: cfg.Logger, events: cfg.Events, now: time.Now,
	}
	return s, nil
}

// Register 挂上 <Mount>/federation/{upstream}/start (按钮链到它) 与 <Mount>/federation/{upstream}/callback
// (上游回来的地址, 在上游处登记)。
func (s *SocialLogin) Register(mux *http.ServeMux) { s.handler.Register(mux) }

// StartURL 按钮要链到的本站地址: <Mount>/federation/<upstream>/start?next=<next>。next 过不了 SafeNext 的被丢掉
// (出发的端点也会再核一次)。upstream 应取自 UpstreamNames; 不认识的名字打开是 404。
func (s *SocialLogin) StartURL(upstream, next string) string {
	if !s.safeNext(next) {
		next = ""
	}
	return federation.StartURLAt(s.mount, upstream, next)
}

// UpstreamNames 配了哪些上游, 按名字排序 (应用据此画按钮; 每次返回一份新的切片)。
func (s *SocialLogin) UpstreamNames() []string { return append([]string(nil), s.names...) }

// Run 后台取各上游的发现文档 (取到之前有退避地重试, 之后定期重取), 阻塞到 ctx 取消且全部任务退出。任务 panic 时拦下、
// 记日志与事件 (engine.task_panicked, 算降级)、退避之后重启。
func (s *SocialLogin) Run(ctx context.Context) {
	background.Supervisor{Logger: s.logger, Events: s.events, Backoff: s.taskRestart}.
		RunAll(ctx, background.UpstreamDiscoveryTasks(s.providers))
	<-ctx.Done()
}

// DiscoverUpstream 取一次名为 upstream 的上游的发现文档 (ctx 约束这一次请求; 已经取到过就什么都不做)。
// 应用可以在启动时有时限地取一次, 取不到照常启动 —— Run 在后台接着取。没有这个上游 → ErrUnknownUpstream。
func (s *SocialLogin) DiscoverUpstream(ctx context.Context, upstream string) error {
	return federation.DiscoverUpstream(ctx, s.providers, upstream)
}

// Readiness 各上游现在能不能用 (名字 upstream-<上游名>, 都是非必需项: 某个上游没就绪只影响用它登录)。
func (s *SocialLogin) Readiness() []ReadinessCheck { return readiness.UpstreamChecks(s.providers) }

func (s *SocialLogin) emit(ctx context.Context, e audit.Event) {
	audit.Notify(ctx, s.logger, s.events, e)
}
