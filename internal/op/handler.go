package op

import (
	"encoding/json"
	"net/http"

	"github.com/bukahou/akasha/internal/client"
	"github.com/bukahou/akasha/internal/ratelimit"
	"github.com/bukahou/akasha/internal/resource"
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
	// ErrorPages 只能在本站显示的授权错误页; nil 时回纯文本
	ErrorPages AuthorizeErrorPages
	// Resources 资源登记 (能给哪些应用接口签访问令牌); nil = 一个都没有
	Resources ResourceDirectory
	// JWKS /jwks 输出的在用公钥集
	JWKS KeySetPublisher
	// Verifier /userinfo 与登出验本服务签的令牌
	Verifier TokenVerifier
	// Consent 同意页与同意记录; nil 时没标 skip_consent 的客户端一律授权失败
	Consent ConsentGate
	Issuer  string
	// UILocales 页面支持的界面语言, 发现文档里声明
	UILocales []string
	// ClientLimiter /token 与 /revoke 按 client_id 限流, 在核对 secret 之前
	// (见 authenticateClient); nil = 不限
	ClientLimiter ratelimit.Limiter
}

// Handler OIDC 协议端点的 HTTP 层。
type Handler struct {
	svc     *Service
	clients client.Directory
	// backChannel 不取说明文档的客户端登记 (见 HandlerDeps.BackChannelClients)
	backChannel client.Directory
	errorPages  AuthorizeErrorPages
	// clientMetadataDocuments 发现文档里声明支持按网址认客户端
	clientMetadataDocuments bool
	// metadataLog 按网址认失败的留痕有节制
	metadataLog *ratelimit.LogGate
	resources   ResourceDirectory
	keySet      KeySetPublisher
	verifier    TokenVerifier
	consent     ConsentGate
	issuer      string
	uiLocales   []string

	clientLimiter ratelimit.Limiter
}

func NewHandler(d HandlerDeps) *Handler {
	resources := d.Resources
	if resources == nil {
		resources = resource.NewEmptyRegistry()
	}
	backChannel := d.BackChannelClients
	if backChannel == nil {
		backChannel = d.Clients
	}
	return &Handler{
		svc: d.Service, clients: d.Clients, resources: resources,
		keySet: d.JWKS, verifier: d.Verifier, consent: d.Consent, issuer: d.Issuer, uiLocales: d.UILocales,
		clientLimiter: d.ClientLimiter,
		backChannel:   backChannel, errorPages: d.ErrorPages,
		clientMetadataDocuments: d.ClientMetadataDocuments,
		metadataLog:             ratelimit.NewLogGate(),
	}
}

// Register 挂载协议端点。
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/openid-configuration", h.discovery)
	// 同一份元数据另挂 RFC 8414 的地址: 只认 OAuth 授权服务器元数据的客户端 (MCP 客户端等)
	// 先找这里。issuer 不带路径, 所以就是这个固定地址 (§3)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.discovery)
	mux.HandleFunc("GET /jwks", h.jwks)
	mux.HandleFunc("GET /authorize", h.authorize)
	mux.HandleFunc("POST /token", h.token)
	// 规范要求至少支持 GET; POST 一并支持 (部分 RP 用表单提交以避免 URL 过长)
	mux.HandleFunc("GET /end_session", h.endSession)
	mux.HandleFunc("POST /end_session", h.endSession)
	mux.HandleFunc("GET /userinfo", h.userinfo)
	mux.HandleFunc("POST /userinfo", h.userinfo)
	mux.HandleFunc("POST /revoke", h.revoke)
	// 健康探针【不在这里】—— 它不是协议端点, 归 server.Health (见 main 的装配)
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
