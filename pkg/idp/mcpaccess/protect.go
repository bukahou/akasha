package mcpaccess

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/internal/crossorigin"
)

// # 一次调用怎么核对 (Protect)
//
//	来源 (Origin) → 令牌 → 账号 → 正文 (限长) → 权限 → 下游
//
//	没带令牌                    401, 不带 error; 带说明文件的地址与 InitialScopes
//	令牌无效、过期、已断开       401 invalid_token
//	账号停用或不存在             403, 不带 WWW-Authenticate: 重新授权也没用, 免得程序反复来问用户
//	权限不够                    403 insufficient_scope, scope 是这次要的加上已有的全部: 程序拿它去重新授权, 漏掉的就丢了
//	网页来源不在允许之列         403
//	这会儿核对不了 (库出错)      503: 不能说成令牌无效, 程序会把好好的令牌扔掉
//	正文太长 / 看不懂            413 / 400
//
// 依据: MCP 规范的授权一章, RFC 6750 §3、RFC 9728 §5。

// ProtectOptions 核对时应用能定的。
type ProtectOptions struct {
	// ScopesFor 这次调用要哪几种权限 (返回的【全都】要有)。返回空的 = 令牌有效就行; 没列到的方法宜返回 InitialScopes, 不要返回空的。
	// 返回了没登记的权限是应用写错了: 回 500 并留痕。一批里有几条时, 每条问一次, 加在一起要。
	//
	// nil = 每次都要 InitialScopes。这时用到更多权限的工具只能自己拒绝, 程序不知道该来补要哪一种。
	ScopesFor func(call Call) []string
	// MaxBodyBytes 正文最长多少字节; 0 = 4 MiB。给了 ScopesFor 时正文要先整个读进内存 (在令牌核对通过之后)
	MaxBodyBytes int64
}

const defaultMaxBodyBytes = 4 << 20

// Protect 保护应用的 MCP 地址: 每次调用先核对令牌与权限, 通过了才交给 next, 是谁在 ctx 里 (CallerFrom)。
//
// 网页里的程序也由它放行: 来源在允许之列的, 浏览器先问的那一次 (OPTIONS) 与跨源的响应头都由它答复, 所以挂的时候不要只挂 POST。
//
// 令牌只认 Authorization 头, 不认查询串与表单 (会留在日志里); 交给 next 的请求里不再带那个头 —— 令牌是给这个应用的,
// 不能转手给别的服务。
//
// ScopesFor 挡在外面, 是为了让程序知道该来补要哪一种权限; 工具真正动手之前要自己再查一次 (Caller.HasScope):
// 权限由做事的那一段代码说了算, 不靠外面拦过。
func (m *MCPAccess) Protect(next http.Handler, opts ProtectOptions) http.Handler {
	if opts.MaxBodyBytes == 0 {
		opts.MaxBodyBytes = defaultMaxBodyBytes
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin, allowed := m.originOfCaller(r)
		if !allowed {
			m.log().InfoContext(r.Context(), "拒绝了别的网页来源的调用", "event", eventCallRefused, "reason", "origin", "origin", r.Header.Get("Origin"))
			refuse(w, http.StatusForbidden, "this origin is not allowed")
			return
		}
		if origin != "" {
			if crossorigin.IsPreflight(r) { // 浏览器先问的那一次不带令牌
				crossorigin.ServePreflight(w, origin, http.MethodPost, http.MethodGet, http.MethodDelete)
				return
			}
			crossorigin.Allow(w.Header(), origin)
		}
		caller, ok := m.authenticateRequest(w, r)
		if !ok {
			return
		}
		r = withoutToken(r.WithContext(context.WithValue(r.Context(), callerKey{}, caller)))
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, opts.MaxBodyBytes)
		}
		if !m.permitted(w, r, caller, opts.ScopesFor) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

type callerKey struct{}

// CallerFrom 这次调用是谁; 请求没有经过 Protect 时为 nil (nil 的 HasScope 一律是 false)。
func CallerFrom(ctx context.Context) *Caller {
	caller, _ := ctx.Value(callerKey{}).(*Caller)
	return caller
}

const eventCallRefused = "mcp.call_refused"

// authenticateRequest 核对令牌; 没通过时已经写出了响应。
func (m *MCPAccess) authenticateRequest(w http.ResponseWriter, r *http.Request) (*Caller, bool) {
	token, given := bearerToken(r)
	if !given {
		m.challenge(w, http.StatusUnauthorized, "", "an access token is required", m.server.DefaultScopes)
		return nil, false
	}
	caller, err := m.Authenticate(r.Context(), token)
	switch {
	case errors.Is(err, ErrInvalidToken):
		m.challenge(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked", m.server.DefaultScopes)
	case errors.Is(err, ErrAccountUnavailable):
		m.log().InfoContext(r.Context(), "拒绝了停用账号的调用", "event", eventCallRefused, "reason", "account_unavailable")
		refuse(w, http.StatusForbidden, "the account is not available")
	case err != nil:
		m.log().ErrorContext(r.Context(), "暂时核对不了访问令牌", "event", eventCallRefused, "reason", "unavailable", "err", err)
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
		refuse(w, http.StatusServiceUnavailable, "the access token could not be checked; try again")
	default:
		return caller, true
	}
	return nil, false
}

// retryAfterSeconds 核对不了时请程序过几秒再来。
const retryAfterSeconds = 5

// bearerToken Authorization: Bearer 后面的那一串。没带、或用的是别的认证方式 → given 为 false (RFC 6750 §3.1: 不带错误码)。
// 带了不止一个 Authorization 时说不准该认哪个: 返回空串, 当成无效。
func bearerToken(r *http.Request) (token string, given bool) {
	values := r.Header.Values("Authorization")
	if len(values) > 1 {
		return "", true
	}
	if len(values) == 0 {
		return "", false
	}
	scheme, rest, _ := strings.Cut(values[0], " ")
	token = strings.TrimSpace(rest)
	return token, strings.EqualFold(scheme, "Bearer") && token != ""
}

// withoutToken 去掉令牌的一份请求; 外层手里的那一份不动。
func withoutToken(r *http.Request) *http.Request {
	r.Header = r.Header.Clone() // WithContext 已经是浅拷贝, 换掉它的 Header 不影响外层
	r.Header.Del("Authorization")
	return r
}

// permitted 这次调用要的权限令牌里有没有; 没有时已经写出了响应。
func (m *MCPAccess) permitted(w http.ResponseWriter, r *http.Request, caller *Caller, scopesFor func(Call) []string) bool {
	needed := m.server.DefaultScopes
	if scopesFor != nil {
		calls, err := readCalls(r)
		var tooLong *http.MaxBytesError
		switch {
		case errors.As(err, &tooLong):
			refuse(w, http.StatusRequestEntityTooLarge, "the request body is too large")
			return false
		case err != nil:
			refuse(w, http.StatusBadRequest, "the request body is not a JSON-RPC message this server can read")
			return false
		}
		if len(calls) > 0 {
			needed = nil
		}
		for _, call := range calls {
			if call == noCall {
				needed = append(needed, m.server.DefaultScopes...)
				continue
			}
			needed = append(needed, scopesFor(call)...)
		}
	}
	missing := false
	for _, scope := range needed {
		if _, registered := m.server.FindScope(scope); !registered {
			m.log().ErrorContext(r.Context(), "ScopesFor 返回了没登记的权限 (Server.Scopes 里没有)", "event", eventCallRefused, "reason", "scope_not_registered", "scope", scope)
			refuse(w, http.StatusInternalServerError, "internal server error")
			return false
		}
		missing = missing || !caller.HasScope(scope)
	}
	if !missing {
		return true
	}
	m.log().InfoContext(r.Context(), "权限不够, 请程序来补要", "event", eventCallRefused, "reason", "insufficient_scope", "client_id", caller.Program.ID, "needed", needed)
	// 按登记的顺序列一遍, 顺带去重
	m.challenge(w, http.StatusForbidden, "insufficient_scope", "this call needs more permissions",
		strings.Fields(m.server.RetainScope(strings.Join(slices.Concat(needed, caller.Scopes), " "))))
	return false
}

// readCalls 读出正文、认出是哪些调用, 再把正文还原给下游。没有正文时一个都没有。
func readCalls(r *http.Request) ([]Call, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	_ = r.Body.Close()
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	if len(body) == 0 {
		return nil, nil
	}
	return parseCalls(body)
}

// challenge 401 与 403: 告诉程序说明文件在哪、该来要哪几种权限。code 为空 = 不带错误码。
// 各项的值都是可打印的 ASCII, 不含 " 与 \ (地址来自 url.URL, 权限名在登记时核对过)。
func (m *MCPAccess) challenge(w http.ResponseWriter, status int, code, desc string, scopes []string) {
	var params []string
	if code != "" {
		params = append(params, `error="`+code+`"`, `error_description="`+desc+`"`)
	}
	params = append(params, `resource_metadata="`+m.metadataURL+`"`)
	if len(scopes) > 0 {
		params = append(params, `scope="`+strings.Join(scopes, " ")+`"`)
	}
	w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
	refuse(w, status, desc)
}

// refuse 不交给下游: 一句英文的说明, 不许缓存。
func refuse(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, text, status)
}
