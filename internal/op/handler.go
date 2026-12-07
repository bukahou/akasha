package op

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/bukahou/akasha/internal/client"
	"github.com/bukahou/akasha/internal/keys"
	"github.com/bukahou/akasha/internal/resource"
)

// HandlerDeps 协议端点的全部依赖, 由装配方注入。
type HandlerDeps struct {
	Service *Service
	// Clients 客户端登记 (谁能来要令牌、能回跳到哪)
	Clients client.Directory
	// Resources 资源登记 (能给哪些应用接口签访问令牌); nil = 一个都没有
	Resources ResourceDirectory
	// JWKS 只用于 /jwks
	JWKS *keys.Manager
	// Verifier /userinfo 与登出验本服务签的令牌
	Verifier TokenVerifier
	// Consent 同意页与同意记录; nil 时没标 skip_consent 的客户端一律授权失败
	Consent ConsentGate
	Issuer  string
	// UILocales 页面支持的界面语言, 发现文档里声明
	UILocales []string
}

// Handler OIDC 协议端点的 HTTP 层。
type Handler struct {
	svc       *Service
	clients   client.Directory
	resources ResourceDirectory
	km        *keys.Manager
	verifier  TokenVerifier
	consent   ConsentGate
	issuer    string
	uiLocales []string
}

func NewHandler(d HandlerDeps) *Handler {
	resources := d.Resources
	if resources == nil {
		resources = resource.NewEmptyRegistry()
	}
	return &Handler{
		svc: d.Service, clients: d.Clients, resources: resources,
		km: d.JWKS, verifier: d.Verifier, consent: d.Consent, issuer: d.Issuer, uiLocales: d.UILocales,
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

// discovery RFC 8414 / OIDC Discovery 发现文档。
func (h *Handler) discovery(w http.ResponseWriter, r *http.Request) {
	doc := map[string]any{
		"issuer":                   h.issuer,
		"authorization_endpoint":   h.issuer + "/authorize",
		"token_endpoint":           h.issuer + "/token",
		"jwks_uri":                 h.issuer + "/jwks",
		"userinfo_endpoint":        h.issuer + "/userinfo",
		"end_session_endpoint":     h.issuer + "/end_session",
		"response_types_supported": []string{"code"},
		"grant_types_supported":    []string{"authorization_code", "refresh_token"},
		// pairwise: 每个 client 拿到不同的 sub, 下游之间无法比对出"这是同一个人"。
		// 各下游面向完全不同的人群, 身份隔离是刻意的。
		"subject_types_supported":               []string{"pairwise"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		// offline_access: 申请了它才签 refresh (OIDC Core §11)
		"scopes_supported":                      []string{"openid", "email", "profile", "offline_access"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": tokenEndpointAuthMethods,
		// 撤销接口 (RFC 7009), 客户端认证与 /token 相同
		"revocation_endpoint":                        h.issuer + "/revoke",
		"revocation_endpoint_auth_methods_supported": tokenEndpointAuthMethods,
		// 授权响应 (成功与失败) 都带 iss (RFC 9207 §3)
		"authorization_response_iss_parameter_supported": true,
		"response_modes_supported":                       []string{"query"},
		// 不支持请求对象 (OIDC Core §6): 不声明时 request_uri_parameter_supported
		// 的缺省值是 true (OIDC Discovery §3), 通用 RP 会以为可以用
		"request_parameter_supported":     false,
		"request_uri_parameter_supported": false,
		// 声明 none 是有意义的: 它告诉 RP "静默认证这条路存在但会失败",
		// RP 据此知道该拿到 login_required 而不是超时
		// consent: 没标 skip_consent 的客户端带上它, 同意过也再问一次
		"prompt_values_supported": []string{"none", "login", "select_account", "consent"},
		// claims_supported 让 RP 知道能拿到哪些字段, 不必靠试。
		// 后半段那些【按 scope 分发】(见 identityClaims): 只申请 openid 的 RP
		// 一个都拿不到 —— 这里声明的是"能拿到什么", 不是"一定会拿到什么"
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "azp", "at_hash", "nonce",
			"email", "email_verified", // scope=email
			"name", "picture", // scope=profile
		},
	}
	// 页面支持的界面语言 (ui_locales 认得的值)
	if len(h.uiLocales) > 0 {
		doc["ui_locales_supported"] = h.uiLocales
	}
	writeJSON(w, http.StatusOK, doc)
}

// tokenEndpointAuthMethods /token 与 /revoke 认的客户端认证方式。
var tokenEndpointAuthMethods = []string{"client_secret_post", "client_secret_basic", "none"}

// jwksMaxAge 公钥集的缓存时长。
//
// 不发缓存头时 RP 每次验签都可能回源, akasha 就成了验签路径上的实时依赖。
// 1 小时是主流 OP 的量级 (Google 同级)。轮换安全性不受影响: 新旧公钥并存于
// JWKS 中, 旧 token 在自然过期前始终验得过, 缓存过期后新公钥自然被取到。
const jwksMaxAge = 3600

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := h.km.JWKS(r.Context())
	if err != nil {
		slog.Error("JWKS 序列化失败", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", jwksMaxAge))
	writeJSON(w, http.StatusOK, set)
}

// authorize 前信道入口。
//
// # 为什么这里【永远】跳登录页, 从不直接发 code
//
// akasha 不保留登录态 (2026-08-16 定案: 完全无会话)。每一次 authorize 都意味着
// 重新走一遍上游认证 —— 没有"已登录用户"这种状态可查, 自然也就没有"直接发 code"
// 这条分支。
//
// 代价是放弃 SSO (从 geass 登录后再进 atlhyper 不会免登录), 换来的是:
//   - 应用之间彻底无关联, 与 pairwise sub 的隔离立场一致
//   - 用户随时能换上游账号 —— 中枢会话会把人静默钉死在第一次登录的那个账号上
//   - akasha 无状态, 无需登出机制, 也没有"30 天窗口"这种攻击面
//
// 实际体验损失有限: 上游 (Google) 自己有会话, 重新走一遍通常只是几百毫秒的
// 静默重定向, 不需要重新输密码。
func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	// 整个请求停车时要放进 cookie (联邦往返与同意页各一个), cookie 有 4KB 上限,
	// 超长时浏览器会悄悄丢掉它, 用户在上游登录完回来才莫名失败。在入口就拒掉
	if len(r.URL.RawQuery) > MaxAuthorizeQueryLength {
		h.failAuthorize(w, r, r.URL.Query(), authErr(ErrCodeInvalidRequest, "the authorization request is too long"))
		return
	}
	a, err := h.validateAuthorizeRequest(r.Context(), r.URL.Query())
	if err != nil {
		h.failAuthorize(w, r, r.URL.Query(), err)
		return
	}
	req := a.req

	// prompt=none 要求"绝不与用户交互"。akasha 不保留登录态, 静默认证永远无法满足 ——
	// 但必须按规范回 error=login_required 给 RP, 而不是把登录页显示出来:
	// SPA 常用隐藏 iframe + prompt=none 探测登录态, 显示登录页会让探测永远无结论。
	if req.RequiresSilentAuth() {
		ae := &AuthorizeError{Code: ErrCodeLoginRequired, Desc: "user interaction is required; this server keeps no login session"}
		if err := RedirectWithError(w, r, req.RedirectURI, ae, req.State, h.issuer); err != nil {
			slog.Error("回投 authorize 错误失败", "err", err, "client_id", req.ClientID)
			http.Error(w, "服务器内部错误", http.StatusInternalServerError)
		}
		return
	}

	// 停车: 原始请求整体作为 next 穿过登录页与上游往返, 认证完成后由
	// CompleteAuthorize 就地续跑 (不再回跳本端点 —— 无会话下那会死循环)
	next := url.QueryEscape("/authorize?" + r.URL.RawQuery)
	http.Redirect(w, r, "/login?next="+next, http.StatusFound)
}

// MaxAuthorizeQueryLength /authorize 查询串的长度上限 (字节)。
//
// 停车的请求原样进 cookie: 联邦往返的签名 cookie 与同意页的加密 cookie 都要装下它
// 再加上各自的随机串与编码膨胀, 仍在浏览器单个 cookie 的 4KB 以内 (测试按这个数核对)。
// 正常的授权请求只有几百字节。
const MaxAuthorizeQueryLength = 2048

// failAuthorize 决定一个 authorize 错误是【回投给 RP】还是【直接显示】。
//
// 这个判断本身就是防开放重定向的关键: 只有当 client 确实存在、且 redirect_uri
// 确实在它的白名单里时, 才可以往那个地址跳。否则任何人都能构造一个指向自己
// 站点的 redirect_uri, 让 akasha 把用户送过去, 而地址栏全程显示可信域名。
//
// 所以次序是固定的: 先独立地把 client 与 redirect_uri 验一遍, 通过了才回投;
// 没通过就只能在本站显示 —— 那时我们无法确认目标地址属于谁。
func (h *Handler) failAuthorize(w http.ResponseWriter, r *http.Request, q url.Values, err error) {
	var ae *AuthorizeError
	if !errors.As(err, &ae) {
		// 内部错误的原文不进协议字段 (可能含非 ASCII 文字与内部细节), 只进日志
		slog.Error("authorize 内部错误", "err", err)
		ae = &AuthorizeError{Code: ErrCodeServerError, Desc: "internal server error"}
	}

	// client_id 或 redirect_uri 重复出现时不知道该信哪一个, 一律不回投
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	if len(q["client_id"]) == 1 && len(q["redirect_uri"]) == 1 && clientID != "" && redirectURI != "" {
		if c, cerr := h.clients.FindByClientID(r.Context(), clientID); cerr == nil {
			if c.ValidateRedirectURI(redirectURI) == nil {
				// 目标可信, 按规范回投
				if rerr := RedirectWithError(w, r, redirectURI, ae, q.Get("state"), h.issuer); rerr == nil {
					slog.Info("回投 authorize 错误", "event", eventAuthorizeRejected, "reason", ae.Code,
						"desc", ae.Desc, "client_id", clientID, "resource", q.Get("resource"))
					return
				}
			}
		}
	}
	// 目标不可信或不可用 —— 只能在本站显示
	slog.Warn("authorize 请求不合法且无法回投", "event", eventAuthorizeRejected, "reason", ae.Code,
		"desc", ae.Desc, "client_id", clientID, "resource", q.Get("resource"))
	http.Error(w, "授权请求不合法: "+ae.Desc, http.StatusBadRequest)
}

// CompleteAuthorize 用刚认证到的身份完成一次停车的 authorize 事务: 签 code 并回跳 RP。
//
// 由 federation 在上游回调成功后调用 (经 main 注入, 避免 federation 依赖 op)。
// next 是停车时保存的原始 "/authorize?..." 请求, 全程受签名 cookie 保护。
//
// 这里【重新校验一遍】client 与 redirect_uri: next 虽有签名保护不可篡改, 但
// 从停车到回来中间隔着整个上游往返, 期间 client 可能已被删除或改了白名单。
// 签发 code 前的最后一道关必须自己把住。
//
// 签 code 之前先过同意 (见 needsConsent): 要问就把人送去同意页, 用户允许后由同意页
// 调 ApproveAuthorize 接着签。
func (h *Handler) CompleteAuthorize(w http.ResponseWriter, r *http.Request, next string, userID int64) {
	a, q, err := h.parkedAuthorization(r.Context(), next)
	if err != nil {
		h.failParked(w, r, q, err)
		return
	}
	ask, err := h.needsConsent(r.Context(), a, userID)
	if err != nil {
		slog.Error("判断是否需要同意失败", "err", err, "client_id", a.req.ClientID)
		http.Redirect(w, r, "/login?error=internal", http.StatusFound)
		return
	}
	if ask {
		if err := h.consent.Ask(w, r, next, userID); err != nil {
			slog.Error("转去同意页失败", "err", err, "client_id", a.req.ClientID)
			http.Redirect(w, r, "/login?error=internal", http.StatusFound)
		}
		return
	}
	h.issueCode(w, r, a, userID)
}

// ApproveAuthorize 用户在同意页点了允许: 重新校验停车的请求, 签 code 并回跳 (不再问)。
//
// 只给同意页用 (经 main 注入); 调它之前同意页已核对过加密凭证与防跨站令牌并记下同意。
func (h *Handler) ApproveAuthorize(w http.ResponseWriter, r *http.Request, next string, userID int64) {
	a, q, err := h.parkedAuthorization(r.Context(), next)
	if err != nil {
		h.failParked(w, r, q, err)
		return
	}
	h.issueCode(w, r, a, userID)
}

// needsConsent 这次授权要不要问用户。
//
//   - 客户端标了 skip_consent (部署者自己的应用): 不问
//   - 回调到本机: 每次都问 —— 证明不了接收方就是这个客户端, 以前同意过也不算 (RFC 8252 §8.6)
//   - prompt=consent: 每次都问 (OIDC Core §3.1.2.1)
//   - 其余: 同一人、同一客户端、同一资源同意过且范围没扩大, 就不问
//
// 没有装配同意 (ConsentGate 为 nil) 时, 没标 skip_consent 的客户端一律报错 —— 宁可
// 授权失败, 也不跳过同意。
func (h *Handler) needsConsent(ctx context.Context, a *authorization, userID int64) (bool, error) {
	if a.client.SkipConsent {
		return false, nil
	}
	if h.consent == nil {
		return false, errors.New("客户端要求同意, 但没有装配同意页")
	}
	if client.IsLocalRedirect(a.req.RedirectURI) || hasPrompt(a.req.Prompt, promptConsent) {
		return true, nil
	}
	granted, err := h.consent.Granted(ctx, userID, a.req.ClientID, a.req.Resource, a.req.Scope)
	if err != nil {
		return false, err
	}
	if granted {
		slog.Info("沿用已有的同意", "event", eventConsentReused, "client_id", a.req.ClientID, "resource", a.req.Resource)
	}
	return !granted, nil
}

// issueCode 签授权码并回跳 RP。
func (h *Handler) issueCode(w http.ResponseWriter, r *http.Request, a *authorization, userID int64) {
	req := a.req
	code, err := h.svc.IssueCode(r.Context(), req, userID)
	if err != nil {
		slog.Error("签发授权码失败", "err", err, "client_id", req.ClientID)
		http.Redirect(w, r, "/login?error=internal", http.StatusFound)
		return
	}
	slog.Info("签发授权码", "client_id", req.ClientID, "user_id", userID)
	if err := RedirectWithCode(w, r, req.RedirectURI, code, req.State, h.issuer); err != nil {
		// code 已签发但送不回去 —— 它 60 秒后自然过期, 无需额外清理
		slog.Error("回跳 RP 失败", "err", err, "client_id", req.ClientID)
		http.Error(w, "服务器内部错误", http.StatusInternalServerError)
		return
	}
}

// DenyAuthorize 把"认证没成功"的结论按规范回投给 RP (RFC 6749 §4.1.2.1)。
//
// 由 federation 在【下游有权知道】的失败上调用 (经 main 注入)。
// 典型场景是账号被封禁: 重试没有意义, 换一个上游 provider 也照样进不去,
// 把人留在 akasha 的裸页面上只会让 RP 永远不知道发生了什么 ——
// 而 geass 用自己的页面告诉用户"该账号无法登录"显然更合适。
// 同意页上用户点了拒绝, 也经这里回投 access_denied。
//
// 与 CompleteAuthorize 同样【重新校验】client 与白名单: 回投的前提永远是
// "这个地址确实属于这个 client"。验不过就退回本站显示, 绝不盲跳。
func (h *Handler) DenyAuthorize(w http.ResponseWriter, r *http.Request, next, errCode, desc string) {
	a, q, err := h.parkedAuthorization(r.Context(), next)
	if err != nil {
		// 连 client 都验不过 —— 交给 failAuthorize 自己判断能不能回投
		h.failParked(w, r, q, err)
		return
	}
	req := a.req
	ae := &AuthorizeError{Code: errCode, Desc: desc}
	if rerr := RedirectWithError(w, r, req.RedirectURI, ae, req.State, h.issuer); rerr != nil {
		slog.Error("回投 authorize 拒绝失败", "err", rerr, "client_id", req.ClientID)
		http.Error(w, "服务器内部错误", http.StatusInternalServerError)
		return
	}
	slog.Info("回投 authorize 拒绝", "error", errCode, "client_id", req.ClientID)
}

// parkedAuthorization 解析并重新校验停车的请求。解析失败时 q 为 nil。
func (h *Handler) parkedAuthorization(ctx context.Context, next string) (*authorization, url.Values, error) {
	u, err := url.Parse(next)
	if err != nil {
		return nil, nil, fmt.Errorf("停车的 authorize 请求解析失败: %w", err)
	}
	q := u.Query()
	a, err := h.validateAuthorizeRequest(ctx, q)
	return a, q, err
}

// failParked 停车的请求已失效 (client 被删、白名单或资源登记变了): 此时用户已完成认证,
// 能回投就回投 (比白页友好); 连解析都失败的, 送回登录页报内部错误。
func (h *Handler) failParked(w http.ResponseWriter, r *http.Request, q url.Values, err error) {
	if q == nil {
		slog.Error("停车的 authorize 请求无法解析", "err", err)
		http.Redirect(w, r, "/login?error=internal", http.StatusFound)
		return
	}
	slog.Warn("停车的 authorize 请求已失效", "err", err)
	h.failAuthorize(w, r, q, err)
}

// ClientNameFromNext 由停车的 authorize 请求取出该 client 的展示名。
//
// 登录页拿它渲染"继续前往 xx"。这【不只是 UX】—— 让用户看见自己正在登录到
// 哪个应用是反钓鱼的一环: 攻击者诱导你点一个看似 atlhyper 的链接, 页面上却
// 写着 geass, 那一刻是唯一能察觉的机会。
//
// 由 op 提供并经 main 注入, 因为查 clients 表是它的事 ——
// login 是个不依赖任何内部包的渲染器, 不该为此认识数据库。
//
// 任何失败都返回空串: 名字缺了页面少一行字而已, 绝不能让登录失败。
func (h *Handler) ClientNameFromNext(ctx context.Context, next string) string {
	u, err := url.Parse(next)
	if err != nil {
		return ""
	}
	clientID := u.Query().Get("client_id")
	if clientID == "" {
		return ""
	}
	c, err := h.clients.FindByClientID(ctx, clientID)
	if err != nil {
		return ""
	}
	return c.Name
}

// authorization 一次校验通过的授权请求, 连同它的客户端与资源登记。
type authorization struct {
	req    *AuthorizeRequest
	client *client.Client
	res    *resource.Resource // 不带资源时为 nil
}

// validateAuthorizeRequest 解析并校验 authorize 参数 + client 注册状态 + 回调白名单 + 资源登记。
// authorize 入口与 CompleteAuthorize 共用它, 保证"进来时"和"发 code 前"用的是同一套判据。
func (h *Handler) validateAuthorizeRequest(ctx context.Context, q url.Values) (*authorization, error) {
	req, err := ParseAuthorizeRequest(q)
	if err != nil {
		return nil, err
	}
	c, err := h.clients.FindByClientID(ctx, req.ClientID)
	if err != nil {
		// client 都不存在, 更谈不上信任它给的 redirect_uri —— 这个错误注定无法回投
		return nil, authErr(ErrCodeUnauthorizedClient, "client is not registered")
	}
	if err := c.ValidateRedirectURI(req.RedirectURI); err != nil {
		return nil, authErr(ErrCodeInvalidRequest, "redirect_uri is not registered for this client")
	}
	a := &authorization{req: req, client: c}
	// 资源要登记过; 实际授予的范围按登记换算 (身份类与不认得的范围忽略, 不带时给全部)。
	// 停车之后回来时再算一遍, 用的是那时的登记 —— 期间资源被删, 这次授权就不成立
	if req.Resource != "" {
		res, err := h.resources.FindResource(req.Resource)
		if err != nil {
			return nil, authErr(ErrCodeInvalidTarget, "the requested resource is not registered")
		}
		req.Scope = res.GrantScope(req.Scope)
		a.res = res
	}
	return a, nil
}

// tokenParams /token 读取的参数。每个最多出现一次 (RFC 6749 §3.2)。
// resource 另算: 出现多次时是 invalid_target (见 tokenResource)。
var tokenParams = []string{
	"grant_type", "code", "redirect_uri", "code_verifier", "refresh_token", "client_id", "client_secret",
}

// token 后信道: client 认证 → code 兑换 / refresh 滚动。
//
// 错误响应按 RFC 6749 §5.2: error_description 只用 ASCII 可打印字符 (英文),
// 且与成功响应一样带 Cache-Control: no-store。
func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "request body is not a valid form")
		return
	}
	if name, repeated := repeatedParam(r.PostForm, tokenParams); repeated {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "parameter "+name+" must not be repeated")
		return
	}

	clientID, clientSecret, err := clientCredentials(r)
	if err != nil {
		var re *InvalidRequestError
		if errors.As(err, &re) {
			writeTokenError(w, http.StatusBadRequest, "invalid_request", re.Desc)
			return
		}
		writeInvalidClient(w)
		return
	}
	c, err := client.Authenticate(r.Context(), h.clients, clientID, clientSecret)
	if err != nil {
		writeInvalidClient(w)
		return
	}
	res, desc := h.tokenResource(r.PostForm)
	if desc != "" {
		slog.Info("token 请求的资源被拒", "event", eventTokenRejected, "client_id", c.ClientID, "reason", desc)
		writeTokenError(w, http.StatusBadRequest, ErrCodeInvalidTarget, desc)
		return
	}

	var ts *TokenSet
	switch grantType := r.PostFormValue("grant_type"); grantType {
	case "authorization_code":
		ts, err = h.svc.ExchangeCode(r.Context(),
			c.ClientID,
			r.PostFormValue("code"),
			r.PostFormValue("code_verifier"),
			r.PostFormValue("redirect_uri"),
			res,
		)
	case "refresh_token":
		ts, err = h.svc.RefreshTokens(r.Context(), c.ClientID, r.PostFormValue("refresh_token"), res)
	case "":
		writeTokenError(w, http.StatusBadRequest, "invalid_request", "missing required parameter: grant_type")
		return
	default:
		writeTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
		return
	}

	if err != nil {
		if code, desc, ok := grantErrorResponse(err); ok {
			if code == ErrCodeInvalidTarget {
				slog.Info("token 请求的资源与授权不一致", "event", eventTokenRejected, "client_id", c.ClientID, "reason", desc)
			}
			writeTokenError(w, http.StatusBadRequest, code, desc)
			return
		}
		// 只有真正的服务端故障才配 500 —— 分错了会让 RP 把"用户被封禁"当成
		// akasha 宕机去重试, 而不是引导用户重新登录。
		slog.Error("token 签发失败", "err", err, "client_id", c.ClientID)
		writeTokenError(w, http.StatusInternalServerError, "server_error", "internal server error")
		return
	}
	slog.Info("签发 token", "client_id", c.ClientID)
	// RFC 6749 §5.1 REQUIRED: token 响应装着凭证, 绝不能被任何中间层缓存。
	// (对比 /jwks 那边发的是 public max-age —— 公钥本就该被缓存, 两者刚好相反)
	setNoStore(w)
	writeJSON(w, http.StatusOK, ts)
}

// tokenResource /token 请求里的 resource (RFC 8707 §2.2): 没带返回 nil。
// desc 非空表示要回 invalid_target, 内容进 error_description。
//
// 带了的必须登记过。与授权时是否一致由 Service 在消费凭证之前核对 ——
// 授权时带了资源、换令牌时没带, 同样不一致。
func (h *Handler) tokenResource(form url.Values) (res *resource.Resource, desc string) {
	if len(form["resource"]) > 1 {
		return nil, "only one resource may be requested"
	}
	uri := form.Get("resource")
	if uri == "" {
		return nil, ""
	}
	res, err := h.resources.FindResource(uri)
	if err != nil {
		return nil, "the requested resource is not registered"
	}
	return res, ""
}

// grantErrors 兑换与刷新中"请求方的错" → RFC 6749 §5.2 的错误码与说明。
// 表外的错误一律当服务端故障 (500)。
//
// 重放与无效用同一句说明: 对外不透露"我们识别出了重放" —— 那等于给攻击者反馈,
// 帮他判断哪张票是真的 (重放已在存储层触发连坐撤销并记了安全事件日志)。
// 授权码不属于这个 client 时也用这一句, 不向别的 client 确认这张码存在。
var grantErrors = []struct {
	err  error
	code string
	desc string
}{
	{ErrPKCEMalformed, "invalid_request", "code_verifier must be 43 to 128 characters of ALPHA / DIGIT / - . _ ~"},
	{ErrCodeInvalid, "invalid_grant", "authorization code is invalid, expired, or already used"},
	{ErrCodeReplayed, "invalid_grant", "authorization code is invalid, expired, or already used"},
	{ErrRedirectURIMismatch, "invalid_grant", "redirect_uri does not match the authorization request"},
	{ErrPKCEMismatch, "invalid_grant", "code_verifier does not match the code_challenge"},
	{ErrRefreshInvalid, "invalid_grant", "refresh token is invalid, expired, or already used"},
	{ErrRefreshReplayed, "invalid_grant", "refresh token is invalid, expired, or already used"},
	{ErrUserUnavailable, "invalid_grant", "the user account is not available"},
	{ErrRefreshExpired, "invalid_grant", "refresh token has reached its maximum lifetime; sign in again"},
	{ErrResourceMismatch, ErrCodeInvalidTarget, "resource does not match the authorization grant"},
}

// grantErrorResponse 把兑换与刷新返回的错误映射成协议错误; ok=false 表示服务端故障。
func grantErrorResponse(err error) (code, desc string, ok bool) {
	var missing *MissingParameterError
	if errors.As(err, &missing) {
		return "invalid_request", "missing required parameter: " + missing.Name, true
	}
	for _, e := range grantErrors {
		if errors.Is(err, e.err) {
			return e.code, e.desc, true
		}
	}
	return "", "", false
}

// clientCredentials 取出请求里的 client 凭证 (RFC 6749 §2.3.1)。
//
//   - Basic 认证的用户名与密码先按 application/x-www-form-urlencoded 解码 ——
//     规范要求客户端编码后再放进 Basic, 不解码就比不上含特殊字符的 secret
//   - 同时用 Basic 与表单里的 client_secret = 一个请求用了两种认证方式, 拒绝 (§2.3)
//   - Basic 之外表单里又带了 client_id 时, 两者必须相同
//
// 返回 *InvalidRequestError 表示请求不合规 (400); 其余错误表示认证失败 (401)。
func clientCredentials(r *http.Request) (clientID, clientSecret string, err error) {
	formID, formSecret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	user, pass, basic := r.BasicAuth()
	if !basic {
		return formID, formSecret, nil
	}
	if formSecret != "" {
		return "", "", &InvalidRequestError{Desc: "client authentication must use only one method"}
	}
	clientID, idErr := url.QueryUnescape(user)
	clientSecret, secretErr := url.QueryUnescape(pass)
	if idErr != nil || secretErr != nil {
		return "", "", errors.New("Basic 认证的凭证不是合法的表单编码")
	}
	if formID != "" && formID != clientID {
		return "", "", &InvalidRequestError{Desc: "client_id in the body does not match the authenticated client"}
	}
	return clientID, clientSecret, nil
}

// writeInvalidClient client 认证失败。RFC 6749 §5.2: 回 401 时必须带 WWW-Authenticate,
// 方案与客户端可用的一致 (本服务支持 Basic)。
func writeInvalidClient(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="akasha"`)
	writeTokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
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

// writeTokenError RFC 6749 §5.2 错误响应。desc 只用 ASCII 可打印字符 (不含 " 与 \)。
func writeTokenError(w http.ResponseWriter, status int, code, desc string) {
	setNoStore(w)
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}
