package op

import (
	"fmt"
	"net/http"
	"net/url"
)

// 授权响应送回客户端的地址: 登记的回调, 后面接上响应的参数。

// appendQuery 在 target 后面接上 params。target 自带的查询串原样保留, 不解开重编 (RFC 6749 §3.1.2 要求保留):
// 重编会改掉写法 ("?flag" 变成 "?flag=", 顺序变了), 含分号的还会整段丢掉。
func appendQuery(target string, params url.Values) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("回调地址解析失败: %w", err)
	}
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += params.Encode()
	return u.String(), nil
}

// RedirectWithError 把错误回投给 RP (RFC 6749 §4.1.2.1)。
//
// ⚠️ 调用前【必须】已经确认 redirect_uri 属于该 client 的白名单。
// 次序反了就是开放重定向漏洞: 任何人都能构造一个指向自己站点的 redirect_uri,
// 让 akasha 把用户送过去 —— 而地址栏全程显示的是可信域名。
//
// issuer 作为 iss 参数带上 (RFC 9207), 与成功的回跳一样。
func RedirectWithError(w http.ResponseWriter, r *http.Request, redirectURI string, ae *AuthorizeError, state, issuer string) error {
	target, err := ErrorRedirectURL(redirectURI, ae, state, issuer)
	if err != nil {
		return err
	}
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// ErrorRedirectURL RedirectWithError 跳去的地址: 回调地址带上 error、error_description、state 与 iss。
func ErrorRedirectURL(redirectURI string, ae *AuthorizeError, state, issuer string) (string, error) {
	q := url.Values{"error": {ae.Code}}
	if ae.Desc != "" {
		q.Set("error_description", ae.Desc)
	}
	// state 必须原样回传 —— RP 靠它把这次响应和自己发起的请求对上
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", issuer)
	return appendQuery(redirectURI, q)
}

// RedirectWithCode 把 code(+state) 送回 RP 回调 (前信道, 只带非机密)。
//
// redirectURI 已过白名单精确匹配, 值来自部署者写进客户端名单的配置 ——
// 但"可信来源"不等于"格式合法": 写坏的白名单值解析不了时返回错误, 由调用方决定怎么说。
//
// iss (RFC 9207): 告诉客户端这个响应来自哪个授权服务器。同时接了几个授权服务器的
// 客户端靠它识破「把别处的授权码混进来」(mix-up 攻击); 不认它的客户端按 RFC 6749
// 忽略不认识的参数, 不受影响。
func RedirectWithCode(w http.ResponseWriter, r *http.Request, redirectURI, code, state, issuer string) error {
	target, err := CodeRedirectURL(redirectURI, code, state, issuer)
	if err != nil {
		return err
	}
	http.Redirect(w, r, target, http.StatusFound)
	return nil
}

// CodeRedirectURL RedirectWithCode 跳去的地址: 回调地址带上 code、state 与 iss。
func CodeRedirectURL(redirectURI, code, state, issuer string) (string, error) {
	q := url.Values{"code": {code}}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", issuer)
	return appendQuery(redirectURI, q)
}
