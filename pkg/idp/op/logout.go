package op

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// # RP 发起的登出 (OIDC RP-Initiated Logout 1.0)
//
// # akasha 无会话, 这个端点还有什么用
//
// 它确实没有会话可结束 —— 但登出流程的价值不止于此:
//
//  1. RP 读 discovery 决定"要不要提供登出联动"。没有 end_session_endpoint,
//     通用 RP 库会认为本 OP 不支持登出, 用户在下游点登出后仍可能被静默登回。
//  2. 它是把用户送回下游落地页的标准出口 —— 下游清完自己的会话后跳来这里,
//     再由这里跳回下游的"已登出"页面。
//
// 所以本实现的重点全在【正确地把人送回去】, 而不是清理状态。
//
// # 新增的攻击面
//
// post_logout_redirect_uri 是一个由请求方指定的跳转目标 —— 与 redirect_uri
// 同性质的开放重定向面。规范要求它必须预先注册, 本实现照做: 未注册的地址一律
// 不跳, 改为在本站显示已登出页。
//
// 已登出页按 ui_locales (RP-Initiated Logout §2) 挑语言, 再看浏览器语言。

// endSessionParams /end_session 读取的参数。每个最多出现一次: 重复时不知道该信哪一个,
// 一律不回跳 (与 /authorize 同一条规矩, RFC 6749 §3.1); ui_locales 重复时当没提供。
var endSessionParams = []string{"post_logout_redirect_uri", "client_id", "id_token_hint", "state", "ui_locales"}

// endSession GET/POST /end_session。
//
// 任何一步不确定 (参数重复、表单读不出来、client 认不出、地址不在白名单) 都只在本站显示
// 已登出页, 不回跳: 登出本身没有状态可清, 不跳最多是用户没回到下游的落地页。
//
// 内置形另有应用的登出钩子 (HandlerDeps.EndSession): 只在请求合规时调 (见 endSessionCheck.valid),
// 在库写响应之前; 它只能加 Set-Cookie, 改不了回跳的判断与响应。
func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	res := h.checkEndSession(r)
	if res.valid && h.endSessionHook != nil {
		h.runEndSessionHook(w, r, res)
	}
	if res.dest == "" {
		h.showLoggedOut(w, r, res.uiLocales)
		return
	}
	h.log().InfoContext(r.Context(), "登出回跳", "client_id", res.clientID)
	http.Redirect(w, r, res.dest, http.StatusFound)
}

// endSessionCheck 一次登出请求的核对结果。
type endSessionCheck struct {
	uiLocales string
	// dest 回跳的地址; 空 = 只在本站显示已登出页
	dest string
	// valid 请求合规: 表单读得出、参数不重复、给了 id_token_hint 就是本服务签的 id_token、它与 client_id 一致;
	// 带了回跳地址时 client 认得出、地址在它的白名单里。不合规时照旧显示已登出页, 但不调应用的登出钩子
	valid bool
	// clientID 发起登出的客户端 (client_id 参数, 或 hint 的 aud); 认不出为空
	clientID string
	// hintClient / hintSub 认得出的 id_token_hint 的 aud 与 sub
	hintClient, hintSub string
}

// checkEndSession 核对登出请求, 决定回不回跳 (日志与改动前逐字相同: 每种不回跳的情形各一条)。
func (h *Handler) checkEndSession(r *http.Request) endSessionCheck {
	q := r.URL.Query()
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.log().InfoContext(r.Context(), "登出请求的表单读不出来, 不执行回跳", "err", err)
			return endSessionCheck{uiLocales: uiLocalesOf(q)}
		}
		q = r.Form
	}
	res := endSessionCheck{uiLocales: uiLocalesOf(q)}
	if name, repeated := repeatedParam(q, endSessionParams); repeated {
		h.log().InfoContext(r.Context(), "登出请求的参数重复, 不执行回跳", "param", name)
		return res
	}

	postLogoutURI := q.Get("post_logout_redirect_uri")
	state := q.Get("state")

	// client_id 参数优先; 缺失时从 id_token_hint 的 aud 推断 (规范允许两者其一)。
	// 两者都给了就必须一致 (RP-Initiated Logout §2): hint 认不出时不拿它比对, 只看 client_id。
	// hint 只在要回跳、或有应用的登出钩子时才验 (没有回跳目标的托管形不必验它)
	hintOK := true
	res.clientID = q.Get("client_id")
	if hint := q.Get("id_token_hint"); hint != "" && (postLogoutURI != "" || h.endSessionHook != nil) {
		res.hintClient, res.hintSub = h.idTokenHint(r.Context(), hint)
		hintOK = res.hintClient != ""
		if res.clientID == "" {
			res.clientID = res.hintClient
		} else if res.hintClient != "" && res.hintClient != res.clientID {
			h.log().WarnContext(r.Context(), "登出请求的 client_id 与 id_token_hint 不一致, 不执行回跳", "client_id", res.clientID)
			return res
		}
	}

	// 无回跳目标: 纯粹告知"已登出"即可
	if postLogoutURI == "" {
		res.valid = hintOK
		return res
	}

	// 要跳转, 就必须先确定这是哪个 client —— 白名单是按 client 存的。
	if res.clientID == "" {
		h.log().InfoContext(r.Context(), "登出请求无法确定 client, 不执行回跳")
		return res
	}

	// 不取说明文档: 按网址认的客户端没有登出回跳地址, 这里认出来也不会跳
	c, err := h.backChannel.FindByClientID(r.Context(), res.clientID)
	if err != nil {
		h.log().InfoContext(r.Context(), "登出请求指向未注册的 client", "client_id", res.clientID)
		return res
	}
	if err := c.ValidatePostLogoutRedirectURI(postLogoutURI); err != nil {
		// 关键防线: 未注册的地址绝不跳 —— 否则任何人都能构造一个登出链接
		// 把用户送去钓鱼站, 而链接本身指向的是可信域名
		h.log().WarnContext(r.Context(), "登出回跳地址不在白名单", "client_id", res.clientID)
		return res
	}

	res.dest = postLogoutURI
	if state != "" {
		// state 原样回传, RP 靠它把这次登出与自己发起的请求对上; 带不上就不跳
		// (白名单里的地址加载时已校验过是绝对地址, 这里解析失败只会是意外)
		u, perr := url.Parse(postLogoutURI)
		if perr != nil {
			h.log().ErrorContext(r.Context(), "登出回跳地址解析失败, 不执行回跳", "err", perr, "client_id", res.clientID)
			res.dest = ""
			return res
		}
		qq := u.Query()
		qq.Set("state", state)
		u.RawQuery = qq.Encode()
		res.dest = u.String()
	}
	res.valid = hintOK
	return res
}

// idTokenHint 从 id_token_hint 中取出 client_id (aud)。
//
// 必须验签: 否则任何人都能伪造一个 hint 来指定登出目标, 绕过"这个 client 是谁"
// 的判断。但【不检查过期】—— 用户登出时手上那张 id_token 通常已经过期,
// 它在这里只用于识别身份来源, 不承担任何授权作用。
// 签名之外还要是本服务签的 id_token: iss 是自己, 头部 typ 是 id_token 的
// (access_token 的 aud 是 issuer 或资源地址, 不是 client)。
//
// 任何失败都返回空串: hint 是可选的辅助信息, 坏了就当没提供, 不该让登出失败。
// 另返回它的 sub (pairwise), 给应用的登出钩子反查用户。
func (h *Handler) idTokenHint(ctx context.Context, hint string) (aud, sub string) {
	if hint == "" {
		return "", ""
	}
	tok, err := h.verifier.VerifyTokenIgnoringExpiry(ctx, hint)
	if err != nil {
		h.log().InfoContext(ctx, "id_token_hint 验签失败, 忽略", "err", err)
		return "", ""
	}
	if typ, _ := tok.Header["typ"].(string); typ != typIDToken {
		h.log().InfoContext(ctx, "id_token_hint 不是 id_token, 忽略", "typ", typ)
		return "", ""
	}
	claims, _ := tok.Claims.(jwt.MapClaims)
	if iss, _ := claims["iss"].(string); iss != h.issuer {
		h.log().InfoContext(ctx, "id_token_hint 的 iss 不是本服务, 忽略")
		return "", ""
	}
	aud, _ = claims["aud"].(string)
	if aud == "" {
		return "", ""
	}
	sub, _ = claims["sub"].(string)
	return aud, sub
}

// EndSessionHook 内置形: 应用结束自己的登录会话 (登出请求合规之后、库写响应之前调)。
//
// w 只收 Set-Cookie (例如清掉应用的会话 cookie); 别的响应头、状态码与正文都被丢掉 —— 响应 (回跳或
// 已登出页) 由库写, 钩子改不了。userID 是经 id_token_hint 认出的用户 (hint 的 sub 按它的 aud 反查
// pairwise 映射); 没给 hint、映射里没有时为空。clientID 是发起登出的客户端, 认不出为空。
// 返回错误或 panic 时登出流程照常完成, 库记日志与事件 (session.ended, Reason hook_failed)。
type EndSessionHook func(w http.ResponseWriter, r *http.Request, userID account.UserID, clientID string) error

// runEndSessionHook 调应用的登出钩子: 只把它加的 Set-Cookie 带进响应; 出错、panic 都不打断登出。
func (h *Handler) runEndSessionHook(w http.ResponseWriter, r *http.Request, res endSessionCheck) {
	ctx := r.Context()
	var userID account.UserID
	if res.hintSub != "" {
		id, err := h.svc.LookupUserBySub(ctx, res.hintClient, res.hintSub)
		if err != nil {
			h.log().ErrorContext(ctx, "登出时反查 id_token_hint 的用户失败, 按认不出处理", "err", err, "client_id", res.hintClient)
		}
		userID = id
	}
	cookies := &cookieOnlyWriter{header: http.Header{}}
	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("应用的登出处理 panic: %v", p)
			}
		}()
		return h.endSessionHook(cookies, r, userID, res.clientID)
	}()
	for _, c := range cookies.header.Values("Set-Cookie") {
		w.Header().Add("Set-Cookie", c)
	}
	event := audit.Event{Kind: audit.SessionEnded, UserID: userID, ClientID: res.clientID}
	if err != nil {
		h.log().ErrorContext(ctx, "应用的登出处理失败, 登出流程照常完成", "err", err, "client_id", res.clientID)
		event.Reason = audit.ReasonHookFailed
	}
	audit.Notify(ctx, h.logger, h.events, event)
}

// cookieOnlyWriter 交给登出钩子的 ResponseWriter: 只记下头 (调用方只取 Set-Cookie), 写正文与状态码都不生效。
type cookieOnlyWriter struct{ header http.Header }

func (c *cookieOnlyWriter) Header() http.Header         { return c.header }
func (c *cookieOnlyWriter) Write(b []byte) (int, error) { return len(b), nil }
func (c *cookieOnlyWriter) WriteHeader(int)             {}
