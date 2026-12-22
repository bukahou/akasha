package op

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// /token 端点自身的协议细节: 必填参数、重复参数、client 认证 (RFC 6749 §2.3、§3.2、§5.2)。
// 兑换与刷新的业务判断在 flow_test.go。

// tokenRaw 用原样的请求体与可选的 Authorization 头调 /token。
func (f *flowFixture) tokenRaw(body, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

// TestToken_缺必填参数 空值等同未提供 (RFC 6749 §3.2), 缺了就是 invalid_request。
func TestToken_缺必填参数(t *testing.T) {
	f := newFlowFixture(t)
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	full := exchangeForm(code, verifierA, appA.redirect())

	for _, name := range []string{"grant_type", "code", "redirect_uri", "code_verifier"} {
		form := url.Values{}
		for k, v := range full {
			form[k] = v
		}
		form.Set(name, "")
		mustTokenError(t, f.token(form, &appA), http.StatusBadRequest, "invalid_request", "缺 "+name)
	}
	mustTokenError(t, f.token(refreshForm(""), &appA), http.StatusBadRequest, "invalid_request", "缺 refresh_token")

	// 对照: 上面那些请求都没有动到这张授权码 —— 带齐参数照常兑换
	mustTokenSet(t, f.token(full, &appA))
}

// TestToken_重复参数 RFC 6749 §3.2: 请求参数不得重复出现。
func TestToken_重复参数(t *testing.T) {
	f := newFlowFixture(t)
	code := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	form := exchangeForm(code, verifierA, appA.redirect())

	for _, name := range []string{"code", "grant_type", "code_verifier"} {
		dup := url.Values{}
		for k, v := range form {
			dup[k] = append([]string(nil), v...)
		}
		dup.Add(name, dup.Get(name))
		mustTokenError(t, f.token(dup, &appA), http.StatusBadRequest, "invalid_request", "重复的 "+name)
	}
	// 不认识的参数按规范忽略, 重复了也不管
	ignored := url.Values{}
	for k, v := range form {
		ignored[k] = v
	}
	ignored["x-unknown"] = []string{"1", "2"}
	mustTokenSet(t, f.token(ignored, &appA))
}

// TestToken_客户端认证 RFC 6749 §2.3.1: Basic 里的凭证先按表单编码解码;
// 一个请求只能用一种认证方式; 认证失败回 401 并带 WWW-Authenticate (§5.2)。
func TestToken_客户端认证(t *testing.T) {
	f := newFlowFixture(t)
	basic := func(id, secret string) string {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.SetBasicAuth(id, secret)
		return r.Header.Get("Authorization")
	}
	exchangeBody := func(extra url.Values) string {
		code := f.login(t, authorizeQuery(appC, appC.redirect(), verifierA), f.user.ID)
		form := exchangeForm(code, verifierA, appC.redirect())
		for k, v := range extra {
			form[k] = v
		}
		return form.Encode()
	}
	encoded := basic(url.QueryEscape(appC.id), url.QueryEscape(appC.secret))

	t.Run("Basic 里按规范编码的 secret 解码后比对", func(t *testing.T) {
		mustTokenSet(t, f.tokenRaw(exchangeBody(nil), encoded))
	})

	t.Run("Basic 里不编码的 secret 被拒", func(t *testing.T) {
		// secret 里的 + 未编码, 按表单解码后成了空格, 与登记的不同
		w := f.tokenRaw(exchangeBody(nil), basic(appC.id, appC.secret))
		mustTokenError(t, w, http.StatusUnauthorized, "invalid_client", "未编码的 Basic 凭证")
	})

	t.Run("表单里的凭证照常可用", func(t *testing.T) {
		mustTokenSet(t, f.tokenRaw(exchangeBody(url.Values{"client_id": {appC.id}, "client_secret": {appC.secret}}), ""))
	})

	t.Run("同时用 Basic 与表单 secret 被拒", func(t *testing.T) {
		w := f.tokenRaw(exchangeBody(url.Values{"client_secret": {appC.secret}}), encoded)
		mustTokenError(t, w, http.StatusBadRequest, "invalid_request", "两种认证方式")
	})

	t.Run("表单里的 client_id 与 Basic 的不同被拒, 相同放行", func(t *testing.T) {
		w := f.tokenRaw(exchangeBody(url.Values{"client_id": {appA.id}}), encoded)
		mustTokenError(t, w, http.StatusBadRequest, "invalid_request", "两个 client_id 不同")
		mustTokenSet(t, f.tokenRaw(exchangeBody(url.Values{"client_id": {appC.id}}), encoded))
	})

	t.Run("认证失败回 401 并带 WWW-Authenticate", func(t *testing.T) {
		for why, w := range map[string]*httptest.ResponseRecorder{
			"Basic 的 secret 错": f.tokenRaw(exchangeBody(nil), basic(appC.id, "wrong")),
			"表单的 secret 错":     f.tokenRaw(exchangeBody(url.Values{"client_id": {appC.id}, "client_secret": {"wrong"}}), ""),
			"Basic 的编码不合法":     f.tokenRaw(exchangeBody(nil), basic("%zz", "x")),
			"没有任何凭证":           f.tokenRaw(exchangeBody(nil), ""),
			"未注册的 client (表单)": f.tokenRaw(exchangeBody(url.Values{"client_id": {"unknown-app"}, "client_secret": {"x"}}), ""),
		} {
			mustTokenError(t, w, http.StatusUnauthorized, "invalid_client", why)
			if got := w.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, "Basic ") {
				t.Errorf("%s: WWW-Authenticate = %q, 期望 Basic 方案", why, got)
			}
		}
	})
}

// TestToken_请求体不合法 表单解码失败也是 invalid_request, 不是 500。
func TestToken_请求体不合法(t *testing.T) {
	f := newFlowFixture(t)
	mustTokenError(t, f.tokenRaw("grant_type=%zz", ""), http.StatusBadRequest, "invalid_request", "坏的表单编码")
	mustTokenError(t, f.tokenRaw("grant_type=password", basicFor(appA)), http.StatusBadRequest, "unsupported_grant_type", "不支持的 grant_type")
}

func basicFor(c flowClient) string {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.SetBasicAuth(c.id, c.secret)
	return r.Header.Get("Authorization")
}

// TestProtocolErrors_说明只含RFC允许的字符 兑换与刷新的每一种协议错误的说明。
// 端点上实际返回的说明由各用例里的 mustTokenError 逐个检查; 这条覆盖映射表里
// 当前没有用例走到的条目。
func TestProtocolErrors_说明只含RFC允许的字符(t *testing.T) {
	for _, e := range grantErrors {
		assertProtocolText(t, "error", e.code)
		assertProtocolText(t, e.err.Error()+" 的说明", e.desc)
	}
	missing, ok := grantErrorResponse(&MissingParameterError{Name: "code_verifier"})
	if !ok || missing.code != "invalid_request" {
		t.Errorf("缺必填参数映射成 (%q, %v), 期望 invalid_request", missing.code, ok)
	}
	assertProtocolText(t, "缺必填参数的说明", missing.desc)
}
