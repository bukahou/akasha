package op

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// 授权请求的参数从哪读、最长多长、哪些值不收。

// 授权请求里会存下来、或要原样送回去的参数最长多少字节。入口按它拒绝, 不等用户登录完、签授权码时才写不进库。
// 自己建表的应用照着留列宽 (按字节; 外壳与 store/sqlstore 的表都放得下)。
const (
	MaxNonceLength       = 255
	MaxRedirectURILength = client.MaxRedirectURILength
	MaxScopeLength       = resource.MaxScopeLength
	MaxResourceLength    = resource.MaxURILength
	// MaxStateLength state 不进库, 只跟着停车的请求走, 所以只受整个请求的上限约束
	MaxStateLength = MaxAuthorizeQueryLength
)

// authorizeValueLimits 逐个核对长度的参数。scope 不在这里: 登录的在补上默认值之后核对 (回 invalid_scope),
// 带资源的由资源登记换算, 原始的长度不管。
var authorizeValueLimits = []struct {
	name string
	max  int
}{
	{"nonce", MaxNonceLength}, {"redirect_uri", MaxRedirectURILength}, {"resource", MaxResourceLength}, {"state", MaxStateLength},
}

// checkAuthorizeValues 存得下、送得回去: 长度在上限内, 是合法的 UTF-8 (库里的文本列不收别的)。
func checkAuthorizeValues(q url.Values) error {
	for _, l := range authorizeValueLimits {
		if len(q.Get(l.name)) > l.max {
			return authErr(ErrCodeInvalidRequest, "parameter "+l.name+" is too long; the limit is "+strconv.Itoa(l.max)+" bytes")
		}
	}
	for _, name := range []string{"nonce", "redirect_uri", "resource", "state", "scope"} {
		if !utf8.ValidString(q.Get(name)) {
			return authErr(ErrCodeInvalidRequest, "parameter "+name+" is not valid UTF-8")
		}
	}
	// 授权响应只经查询串送回; 别的方式不悄悄换掉 —— 应用会在它等着的地方等不到响应
	if mode := q.Get("response_mode"); mode != "" && mode != "query" {
		return authErr(ErrCodeInvalidRequest, "response_mode must be query")
	}
	return nil
}

// maxMaxAge max_age 认的上限 (再大就等于不限)。
const maxMaxAge = 10 * 365 * 24 * time.Hour

// parseMaxAge max_age (OIDC Core §3.1.2.1): 非负整数, 单位秒; 没给返回 nil。
func parseMaxAge(v string) (*time.Duration, error) {
	if v == "" {
		return nil, nil
	}
	seconds, err := strconv.ParseUint(v, 10, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, authErr(ErrCodeInvalidRequest, "max_age must be a non-negative integer")
	}
	age := maxMaxAge
	if seconds < uint64(maxMaxAge/time.Second) {
		age = time.Duration(seconds) * time.Second
	}
	return &age, nil
}

// authorizeParameters 授权请求的参数 q, 与写成查询串的 raw (停车用它)。GET 在查询串里, raw 就是原样的那一串;
// POST 在表单里 (OIDC Core §3.1.2.1 要求两种都收), 查询串里另有的一起算: 同一个参数两边都有就是重复。
//
// err 非 nil = 有解不开的键值对 (没编码的分号、写坏的 %)。这时 q 里只有解得开的那些, 只能拿来判断往哪回投, 不能当成
// 完整的请求继续: 丢掉的可能是 prompt=none、resource 这种一丢意思就变的参数。
func authorizeParameters(r *http.Request) (raw string, q url.Values, err error) {
	if r.Method == http.MethodPost {
		err = r.ParseForm()
		return r.Form.Encode(), r.Form, err
	}
	q, err = url.ParseQuery(r.URL.RawQuery)
	return r.URL.RawQuery, q, err
}

// errMalformedQuery 请求里有解不开的键值对。
var errMalformedQuery = authErr(ErrCodeInvalidRequest, "the request contains a malformed parameter; percent-encode reserved characters")
