package op

import (
	"net/http"
	"strings"
)

// 协议端点的路径: 路由、发现文档里的端点地址、停车断点都从这里取。
const (
	discoveryPath  = "/.well-known/openid-configuration"
	asMetadataPath = "/.well-known/oauth-authorization-server"
	jwksPath       = "/jwks"
	authorizePath  = "/authorize"
	tokenPath      = "/token"
	userinfoPath   = "/userinfo"
	endSessionPath = "/end_session"
	revokePath     = "/revoke"
)

// EndpointKind 协议端点按「靠什么认证、流量从哪来」分的种类。
//
// 全局中间件对一个路径怎么限流、放不放行跨源, 由它的种类推出 (对应关系在装配处):
// 端点的路径只在下面的 routes 里写一次, 全局中间件不另抄一份路径表。
type EndpointKind int

const (
	// KindBrowser 浏览器顶级导航 (/authorize、/end_session): 不需要跨源
	KindBrowser EndpointKind = iota
	// KindClientAuth 后信道, 靠客户端认证 (/token、/revoke): 来自各应用的后端
	KindClientAuth
	// KindBearer 靠 Authorization: Bearer (/userinfo)
	KindBearer
	// KindPublic 公开数据 (/jwks、两份发现文档): 进程内取, 很便宜
	KindPublic
)

// Endpoint 一个协议端点的路径与种类。
type Endpoint struct {
	Path string
	Kind EndpointKind
}

// route 一个协议端点的路由: 路径与种类、接受的方法、处理函数。
type route struct {
	Endpoint
	methods []string
	serve   func(*Handler, http.ResponseWriter, *http.Request)
}

var (
	methodGet     = []string{http.MethodGet}
	methodPost    = []string{http.MethodPost}
	methodGetPost = []string{http.MethodGet, http.MethodPost}
)

// routes 本包对外的全部协议端点。健康探针不在这里 —— 它不是协议端点, 归 server.Health。
var routes = []route{
	{Endpoint{discoveryPath, KindPublic}, methodGet, (*Handler).discovery},
	// 同一份元数据另挂 RFC 8414 的地址: 只认 OAuth 授权服务器元数据的客户端 (MCP 客户端等)
	// 先找这里。issuer 不带路径, 所以就是这个固定地址 (§3)
	{Endpoint{asMetadataPath, KindPublic}, methodGet, (*Handler).discovery},
	{Endpoint{jwksPath, KindPublic}, methodGet, (*Handler).jwks},
	// OIDC Core §3.1.2.1: GET 与 POST 都要收
	{Endpoint{authorizePath, KindBrowser}, methodGetPost, (*Handler).authorize},
	{Endpoint{tokenPath, KindClientAuth}, methodPost, (*Handler).token},
	// 规范要求至少支持 GET; POST 一并支持 (部分 RP 用表单提交以避免 URL 过长)
	{Endpoint{endSessionPath, KindBrowser}, methodGetPost, (*Handler).endSession},
	{Endpoint{userinfoPath, KindBearer}, methodGetPost, (*Handler).userinfo},
	{Endpoint{revokePath, KindClientAuth}, methodPost, (*Handler).revoke},
}

// Endpoints 本包注册的全部协议端点 (装配处据此给全局中间件配限流分类与跨源放行)。
// 路径是挂在根下时的; 挂在路径前缀下时见 EndpointsAt。
func Endpoints() []Endpoint { return EndpointsAt("") }

// EndpointsAt 端点挂在路径前缀 mount 下时的全部协议端点: 两份发现文档仍在根的 /.well-known/ 下,
// 其余路径带上 mount。
func EndpointsAt(mount string) []Endpoint {
	out := make([]Endpoint, len(routes))
	for i, rt := range routes {
		out[i] = Endpoint{Path: mountedPath(mount, rt.Path), Kind: rt.Kind}
	}
	return out
}

// mountedPath 端点在路径前缀 mount 下的路径。发现文档 (/.well-known/ 下) 不随前缀变:
// issuer 不带路径, 客户端按 RFC 8414 §3 与 OIDC Discovery §4 只到根下的固定地址找它。
func mountedPath(mount, path string) string {
	if strings.HasPrefix(path, wellKnownPrefix) {
		return path
	}
	return mount + path
}

// wellKnownPrefix 发现文档所在的路径前缀。
const wellKnownPrefix = "/.well-known/"

// Register 挂载协议端点 (见 routes; 只给一个资源签时见 resourceOnlyRoutes)。
func (h *Handler) Register(mux *http.ServeMux) {
	for _, rt := range h.routes() {
		serve := func(w http.ResponseWriter, r *http.Request) { rt.serve(h, w, r) }
		path := mountedPath(h.mount, rt.Path)
		if h.onlyResource != nil && rt.Kind != KindBrowser {
			serve = h.openToWebPages(mux, path, rt.methods, serve)
		}
		for _, method := range rt.methods {
			mux.HandleFunc(method+" "+path, serve)
		}
	}
}
