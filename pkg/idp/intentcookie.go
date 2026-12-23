package idp

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// # 带意图的上游往返 (绑定、上游再认证) 的状态
//
// 往返本身与登录相同 (rp 的状态 cookie 管 state、nonce、PKCE、next)。意图另放一个 cookie, 种在应用调 BeginLink /
// BeginReauth 的那个响应上 (应用已认证、已防跨站请求伪造的请求), 名字带这次往返的 state, Path 与状态 cookie 相同
// (只随回调发送), 有效期也相同。
//
// 内容是「意图 + 签出时刻」, 签名里另算进三样不写进内容的: 目标用户的编号、这次往返的 state、上游名。回调时用
// 这个浏览器现在登录的用户 (SignIn.SessionUser) 重算签名: 不是发起时的那个用户 (或没登录)、拿到别的往返上、
// 换了意图, 签名都对不上, 一律拒绝。用户编号因此不出现在 cookie 里。
//
// 「这一趟带意图」另签进 rp 的状态 cookie: 交给 rp 的 next 前面加一个标记 (markIntentNext; rp 只签名、原样交回)。
// 回调时状态里的 next 带标记而意图 cookie 不在 (丢了), 或意图 cookie 在而 next 不带标记, 都按 session_mismatch 拒绝,
// 不退化成普通的上游登录 (去绑定的人被登进另一个账号)。两样都没有 = 普通的上游登录。

const (
	intentCookieInfo = "idp-upstream-intent-v1"
	// intentStateLen cookie 名里取 state 的前几位 (rp 的 state 是 64 位十六进制; 与状态 cookie 名里的 8 位错开)
	intentStateLen = 16
	// intentCookieMark cookie 名里标明这是意图 (与状态 cookie、停车句柄的 cookie 分开)
	intentCookieMark = "i_"
)

var (
	// errIntentInvalid 意图 cookie 的签名对不上 (不是这个用户、不是这次往返、被改过) 或已过期
	errIntentInvalid = errors.New("带意图的往返状态无效")
	// errNoState 上游授权地址里没有 state (rp 的约定变了)
	errNoState = errors.New("上游授权地址里没有 state")
)

// intentNextMark 带意图的往返交给 rp 的 next 的开头 (后面接意图、\x00、应用给的 next)。以 \x00 开头: 应用的回跳判据
// 不会放行它, 普通登录的入口也带不进来 (内置形的入口另外挡掉它)。
const intentNextMark = "\x00intent:"

// markIntentNext 带意图的往返交给 rp 的 next。
func markIntentNext(kind, next string) string { return intentNextMark + kind + "\x00" + next }

// cutIntentNext rp 交回的 next 带意图的标记时, 拆出意图与应用给的 next; 不带时 marked 为 false, next 原样。
func cutIntentNext(raw string) (kind, next string, marked bool) {
	body, ok := strings.CutPrefix(raw, intentNextMark)
	if !ok {
		return "", raw, false
	}
	kind, next, _ = strings.Cut(body, "\x00")
	return kind, next, true
}

// intentCookies 签发、核对、清掉意图 cookie。
type intentCookies struct {
	key    []byte
	spots  map[string]cookieSpot
	ttl    map[string]time.Duration
	secure bool
	now    func() time.Time
}

func newIntentCookies(secret string, upstreams []federation.OIDCUpstream, mount string, secure bool) *intentCookies {
	c := &intentCookies{key: deriveKey(secret, intentCookieInfo), spots: cookieSpotsOf(upstreams, mount),
		ttl: map[string]time.Duration{}, secure: secure, now: time.Now}
	for _, u := range upstreams {
		ttl := u.FlowTTL
		if ttl <= 0 {
			ttl = federation.DefaultFlowTTL
		}
		c.ttl[u.Name] = ttl
	}
	return c
}

// intentBody 意图 cookie 的内容。
type intentBody struct {
	Kind string `json:"k"`
	At   int64  `json:"t"`
}

func (c *intentCookies) name(spot cookieSpot, state string) string {
	return spot.prefix + intentCookieMark + state[:intentStateLen]
}

func intentBound(userID account.UserID, state, provider string) string {
	return string(userID) + "\x00" + state + "\x00" + provider
}

// stateOf 上游授权地址里的 state。
func stateOf(authURL string) (string, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	state := u.Query().Get("state")
	if len(state) < intentStateLen {
		return "", errNoState
	}
	return state, nil
}

// set 在 w 上种意图 cookie。
func (c *intentCookies) set(w http.ResponseWriter, provider, state, kind string, userID account.UserID) error {
	spot, ok := c.spots[provider]
	if !ok || len(state) < intentStateLen {
		return errNoState
	}
	raw, err := json.Marshal(intentBody{Kind: kind, At: c.now().Unix()})
	if err != nil {
		return err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	value := payload + "." + base64.RawURLEncoding.EncodeToString(mac(c.key, intentBound(userID, state, provider), payload))
	http.SetCookie(w, &http.Cookie{
		Name: c.name(spot, state), Value: value, Path: spot.path, MaxAge: int(c.ttl[provider] / time.Second),
		HttpOnly: true, Secure: c.secure, SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// take 回调时取出这次往返的意图 cookie 并清掉它; 没有返回 false (普通的上游登录)。
func (c *intentCookies) take(w http.ResponseWriter, r *http.Request, provider, state string) (string, bool) {
	spot, ok := c.spots[provider]
	if !ok || len(state) < intentStateLen {
		return "", false
	}
	cookie, err := r.Cookie(c.name(spot, state))
	if err != nil {
		return "", false
	}
	http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: spot.path, MaxAge: -1,
		HttpOnly: true, Secure: c.secure, SameSite: http.SameSiteLaxMode})
	return cookie.Value, true
}

// peek 同 take, 不清掉 (上游回调报错时状态留着, 用户可以重试)。
func (c *intentCookies) peek(r *http.Request, provider, state string) (string, bool) {
	spot, ok := c.spots[provider]
	if !ok || len(state) < intentStateLen {
		return "", false
	}
	cookie, err := r.Cookie(c.name(spot, state))
	if err != nil {
		return "", false
	}
	return cookie.Value, true
}

// open 用现在登录的用户核对意图 cookie, 返回意图。
func (c *intentCookies) open(value string, userID account.UserID, state, provider string) (string, error) {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok || userID == "" {
		return "", errIntentInvalid
	}
	got, err := strictBase64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac(c.key, intentBound(userID, state, provider), payload)) {
		return "", errIntentInvalid
	}
	raw, err := strictBase64.DecodeString(payload)
	var b intentBody
	if err != nil || json.Unmarshal(raw, &b) != nil {
		return "", errIntentInvalid
	}
	issued := time.Unix(b.At, 0)
	if now := c.now(); now.Before(issued.Add(-time.Minute)) || !now.Before(issued.Add(c.ttl[provider])) {
		return "", errIntentInvalid
	}
	if b.Kind != federation.IntentLink && b.Kind != federation.IntentReauth {
		return "", errIntentInvalid
	}
	return b.Kind, nil
}
