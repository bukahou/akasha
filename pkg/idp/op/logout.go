package op

import (
	"context"
	"net/http"
	"net/url"

	"github.com/golang-jwt/jwt/v5"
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
func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			h.log().InfoContext(r.Context(), "登出请求的表单读不出来, 不执行回跳", "err", err)
			h.showLoggedOut(w, r, uiLocalesOf(q))
			return
		}
		q = r.Form
	}
	uiLocales := uiLocalesOf(q)
	if name, repeated := repeatedParam(q, endSessionParams); repeated {
		h.log().InfoContext(r.Context(), "登出请求的参数重复, 不执行回跳", "param", name)
		h.showLoggedOut(w, r, uiLocales)
		return
	}

	postLogoutURI := q.Get("post_logout_redirect_uri")
	state := q.Get("state")

	// 无回跳目标: 纯粹告知"已登出"即可
	if postLogoutURI == "" {
		h.showLoggedOut(w, r, uiLocales)
		return
	}

	// 要跳转, 就必须先确定这是哪个 client —— 白名单是按 client 存的。
	// client_id 参数优先; 缺失时从 id_token_hint 的 aud 推断 (规范允许两者其一)。
	// 两者都给了就必须一致 (RP-Initiated Logout §2): hint 认不出时不拿它比对, 只看 client_id。
	clientID := q.Get("client_id")
	if hint := q.Get("id_token_hint"); hint != "" {
		hinted := h.clientFromIDTokenHint(r.Context(), hint)
		if clientID == "" {
			clientID = hinted
		} else if hinted != "" && hinted != clientID {
			h.log().WarnContext(r.Context(), "登出请求的 client_id 与 id_token_hint 不一致, 不执行回跳", "client_id", clientID)
			h.showLoggedOut(w, r, uiLocales)
			return
		}
	}
	if clientID == "" {
		h.log().InfoContext(r.Context(), "登出请求无法确定 client, 不执行回跳")
		h.showLoggedOut(w, r, uiLocales)
		return
	}

	// 不取说明文档: 按网址认的客户端没有登出回跳地址, 这里认出来也不会跳
	c, err := h.backChannel.FindByClientID(r.Context(), clientID)
	if err != nil {
		h.log().InfoContext(r.Context(), "登出请求指向未注册的 client", "client_id", clientID)
		h.showLoggedOut(w, r, uiLocales)
		return
	}
	if err := c.ValidatePostLogoutRedirectURI(postLogoutURI); err != nil {
		// 关键防线: 未注册的地址绝不跳 —— 否则任何人都能构造一个登出链接
		// 把用户送去钓鱼站, 而链接本身指向的是可信域名
		h.log().WarnContext(r.Context(), "登出回跳地址不在白名单", "client_id", clientID)
		h.showLoggedOut(w, r, uiLocales)
		return
	}

	dest := postLogoutURI
	if state != "" {
		// state 原样回传, RP 靠它把这次登出与自己发起的请求对上; 带不上就不跳
		// (白名单里的地址加载时已校验过是绝对地址, 这里解析失败只会是意外)
		u, perr := url.Parse(postLogoutURI)
		if perr != nil {
			h.log().ErrorContext(r.Context(), "登出回跳地址解析失败, 不执行回跳", "err", perr, "client_id", clientID)
			h.showLoggedOut(w, r, uiLocales)
			return
		}
		qq := u.Query()
		qq.Set("state", state)
		u.RawQuery = qq.Encode()
		dest = u.String()
	}
	h.log().InfoContext(r.Context(), "登出回跳", "client_id", clientID)
	http.Redirect(w, r, dest, http.StatusFound)
}

// clientFromIDTokenHint 从 id_token_hint 中取出 client_id (aud)。
//
// 必须验签: 否则任何人都能伪造一个 hint 来指定登出目标, 绕过"这个 client 是谁"
// 的判断。但【不检查过期】—— 用户登出时手上那张 id_token 通常已经过期,
// 它在这里只用于识别身份来源, 不承担任何授权作用。
// 签名之外还要是本服务签的 id_token: iss 是自己, 头部 typ 是 id_token 的
// (access_token 的 aud 是 issuer 或资源地址, 不是 client)。
//
// 任何失败都返回空串: hint 是可选的辅助信息, 坏了就当没提供, 不该让登出失败。
func (h *Handler) clientFromIDTokenHint(ctx context.Context, hint string) string {
	if hint == "" {
		return ""
	}
	tok, err := h.verifier.VerifyTokenIgnoringExpiry(ctx, hint)
	if err != nil {
		h.log().InfoContext(ctx, "id_token_hint 验签失败, 忽略", "err", err)
		return ""
	}
	if typ, _ := tok.Header["typ"].(string); typ != typIDToken {
		h.log().InfoContext(ctx, "id_token_hint 不是 id_token, 忽略", "typ", typ)
		return ""
	}
	claims, _ := tok.Claims.(jwt.MapClaims)
	if iss, _ := claims["iss"].(string); iss != h.issuer {
		h.log().InfoContext(ctx, "id_token_hint 的 iss 不是本服务, 忽略")
		return ""
	}
	aud, _ := claims["aud"].(string)
	return aud
}
