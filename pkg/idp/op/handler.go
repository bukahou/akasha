package op

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/ratelimit"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// HandlerDeps 协议端点的全部依赖, 由装配方注入。
type HandlerDeps struct {
	Service *Service
	// Clients 客户端登记 (谁能来要令牌、能回跳到哪)。授权请求 (前信道) 用它:
	// 按网址认的客户端在这里取说明文档
	Clients client.Directory
	// BackChannelClients 换令牌、撤销、登出与只要名字的地方用的客户端登记: 不取说明文档
	// (见 clientmeta.Directory.Offline)。nil = 与 Clients 相同
	BackChannelClients client.Directory
	// ClientMetadataDocuments 开着按网址认客户端 (列了可信前缀): 发现文档里声明
	ClientMetadataDocuments bool
	// Pages 只能在本站显示给人看的页面 (授权错误、已登出等); nil 时回纯文本
	Pages NoticePages
	// Resources 资源登记 (能给哪些应用接口签访问令牌); nil = 一个都没有
	Resources ResourceDirectory
	// JWKS /jwks 输出的在用公钥集
	JWKS KeySetPublisher
	// Verifier /userinfo 与登出验本服务签的令牌
	Verifier TokenVerifier
	// Consent 同意页与同意记录; nil 时需要问的授权一律失败
	Consent ConsentGate
	Issuer  string
	// Mount 端点挂在哪个路径前缀下 (如 "/oauth"; 空串 = 根)。两份发现文档不随它变, 固定在根的
	// /.well-known/ 下 (issuer 不带路径, RFC 8414 §3); 发现文档里的各端点地址带上它
	Mount string
	// UILocales 页面支持的界面语言, 发现文档里声明
	UILocales []string
	// ClientLimiter /token 与 /revoke 按 client_id 限流, 在核对 secret 之前
	// (见 authenticateClient); nil = 不限
	ClientLimiter ratelimit.Limiter
	// Login 把人送去登录页的地址 (必填)
	Login LoginLinks
	// Logger 协议端点的日志; nil = 写日志那一刻的 slog.Default()
	Logger *slog.Logger
	// Events 签发令牌的事件通知; nil = 不通知
	Events audit.Observer
	// EndSession 内置形: 登出请求合规时让应用结束自己的登录会话 (见 EndSessionHook); nil = 不调
	EndSession EndSessionHook
	// OnlyResource 只给这一个资源签访问令牌, 不给别的应用登录 (见 resourceonly.go); 它也要在 Resources 里。
	// 这时 JWKS、Verifier、EndSession、UILocales 不用。nil = 完整的一套端点
	OnlyResource *resource.Resource
	// Realm 401 的 WWW-Authenticate 里的 realm: 给人看的名字, 只用可打印的 ASCII, 不含 " 与 \; 空串 = defaultRealm
	Realm string
	// ListedClients 只在 OnlyResource 时有意义: 另有固定的客户端名单 (可以有带密钥的), 说明里据此写认证方式
	ListedClients bool
	// Park 停车的请求存到服务端, 返回把浏览器送去的地址; nil = Login.Resume (请求整个放在地址里)
	Park func(ctx context.Context, next string) (location string, err error)
}

// LoginLinks 把人送去登录页的地址。登录页归 login 包, 由装配方从它那里取来注入 (op 不依赖它)。
type LoginLinks struct {
	// Resume 带着停车的请求去登录页 (认证完成后续跑这个请求)
	Resume func(next string) string
	// InternalError 出了内部错误时回登录页的地址 (页面提示稍后重试)
	InternalError string
}

// Handler OIDC 协议端点的 HTTP 层。
type Handler struct {
	svc     *Service
	clients client.Directory
	// backChannel 不取说明文档的客户端登记 (见 HandlerDeps.BackChannelClients)
	backChannel client.Directory
	pages       NoticePages
	// clientMetadataDocuments 发现文档里声明支持按网址认客户端
	clientMetadataDocuments bool
	// metadataLog 按网址认失败的留痕有节制
	metadataLog *ratelimit.LogGate
	resources   ResourceDirectory
	keySet      KeySetPublisher
	verifier    TokenVerifier
	consent     ConsentGate
	issuer      string
	mount       string
	uiLocales   []string

	clientLimiter ratelimit.Limiter
	login         LoginLinks
	logger        *slog.Logger
	events        audit.Observer
	// endSessionHook 内置形的应用登出钩子; nil = 没有
	endSessionHook EndSessionHook

	realm        string
	onlyResource *resource.Resource
	authMethods  []string
	park         func(ctx context.Context, next string) (location string, err error)
}

// errMissingLoginLinks 没给登录页地址: 要把人送去登录页时 (每一次授权都要) 才会发现, 所以在构造时就拒绝。
var errMissingLoginLinks = errors.New("协议端点缺少登录页地址 (HandlerDeps.Login 的 Resume 与 InternalError 都必填)")

// defaultRealm HandlerDeps.Realm 没给时用的。已经接入的客户端见到的就是它, 不改。
const defaultRealm = "akasha"

func NewHandler(d HandlerDeps) (*Handler, error) {
	if d.Park == nil && (d.Login.Resume == nil || d.Login.InternalError == "") {
		return nil, errMissingLoginLinks
	}
	if d.OnlyResource == nil && d.Service != nil && d.Service.signer == nil {
		return nil, errLoginNotOffered
	}
	resources := d.Resources
	if resources == nil {
		resources = resource.NewEmptyRegistry()
	}
	realm := d.Realm
	if realm == "" {
		realm = defaultRealm
	}
	backChannel := d.BackChannelClients
	if backChannel == nil {
		backChannel = d.Clients
	}
	return &Handler{
		svc: d.Service, clients: d.Clients, resources: resources,
		keySet: d.JWKS, verifier: d.Verifier, consent: d.Consent, issuer: d.Issuer, mount: d.Mount, uiLocales: d.UILocales,
		clientLimiter: d.ClientLimiter, login: d.Login,
		backChannel: backChannel, pages: d.Pages,
		clientMetadataDocuments: d.ClientMetadataDocuments,
		metadataLog:             ratelimit.NewLogGate(),
		logger:                  d.Logger,
		events:                  d.Events,
		endSessionHook:          d.EndSession,
		realm:                   realm,
		onlyResource:            d.OnlyResource,
		authMethods:             authMethodsOf(d.OnlyResource, d.ListedClients),
		park:                    d.Park,
	}, nil
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
