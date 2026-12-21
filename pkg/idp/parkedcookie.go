package idp

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 内置形的上游往返: next 里带着停车请求的句柄。
//
// 往返状态 cookie 把 next 连同 state、nonce、PKCE 一起签名后 base64 编码, 句柄本身又是停车请求的 base64,
// 两层膨胀之后, 最长的合法授权请求 (op.MaxAuthorizeQueryLength) 会让状态 cookie 超过浏览器单个 cookie
// 约 4KB 的上限 —— 浏览器悄悄丢掉它, 用户在上游登录完回来才失败 (原因 state)。
//
// 所以出发前把 next 里的句柄换成短记号 (~ + 句柄摘要), 句柄原样另放一个 cookie (名字带同一个摘要,
// Path 与状态 cookie 相同, 只随回调发送); 回调时按记号取回、核对摘要与句柄的签名再换回去。
// 句柄只是 base64url 与 '.', 原样就是合法的 cookie 值, 不再膨胀。
// 托管形不经过这里 (它的 next 是库自己的断点, 早已核对过长度)。

// parkedDigestLen 记号里摘要的长度 (base64url 字符; 22 个 = 132 比特)。
const parkedDigestLen = 22

// parkedMarker 记号的开头。'~' 是 URL 的非保留字符, 放在查询参数里不用转义。
const parkedMarker = "~"

// parkedCookies 每个上游的 cookie 前缀与 Path (与它的往返状态 cookie 相同), 句柄的有效期, 是否 Secure。
type parkedCookies struct {
	handles *handleSealer
	spots   map[string]cookieSpot
	secure  bool
	ttl     time.Duration
}

type cookieSpot struct{ prefix, path string }

func newParkedCookies(handles *handleSealer, upstreams []federation.OIDCUpstream, mount string, secure bool) *parkedCookies {
	return &parkedCookies{handles: handles, spots: cookieSpotsOf(upstreams, mount), secure: secure, ttl: handles.requestTTL}
}

// cookieSpotsOf 每个上游的往返状态 cookie 的前缀与 Path (没给的取默认): 库自己另放的 cookie (停车请求的句柄、
// 带意图的往返) 与状态 cookie 放在同一处, 只随回调发送。
func cookieSpotsOf(upstreams []federation.OIDCUpstream, mount string) map[string]cookieSpot {
	spots := make(map[string]cookieSpot, len(upstreams))
	for _, u := range upstreams {
		spot := cookieSpot{prefix: u.CookiePrefix, path: u.CookiePath}
		if spot.prefix == "" {
			spot.prefix = federation.DefaultCookiePrefix
		}
		if spot.path == "" {
			spot.path = federation.CookiePath(mount)
		}
		spots[u.Name] = spot
	}
	return spots
}

func parkedDigest(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:parkedDigestLen]
}

func (s cookieSpot) name(digest string) string { return s.prefix + "h_" + digest }

// pack next 的查询参数里有库签过的句柄时, 把它换成记号, 句柄另放进 cookie; 否则原样。
func (p *parkedCookies) pack(w http.ResponseWriter, provider, next string) string {
	spot, ok := p.spots[provider]
	handle := p.handleIn(next)
	if !ok || handle == "" || !strings.Contains(next, handle) {
		return next
	}
	digest := parkedDigest(handle)
	http.SetCookie(w, &http.Cookie{
		Name: spot.name(digest), Value: handle, Path: spot.path, MaxAge: int(p.ttl / time.Second),
		HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteLaxMode,
	})
	return strings.Replace(next, handle, parkedMarker+digest, 1)
}

// unpack 把 next 里的记号换回句柄 (取回放句柄的 cookie 并清掉它)。取不到、摘要或签名对不上时原样返回:
// 应用拿着记号去续跑, 得到 ErrInvalidHandle (「授权请求已失效」)。
func (p *parkedCookies) unpack(w http.ResponseWriter, r *http.Request, provider, next string) string {
	spot, ok := p.spots[provider]
	if !ok {
		return next
	}
	for i := strings.Index(next, parkedMarker); i >= 0 && i+1+parkedDigestLen <= len(next); {
		digest := next[i+1 : i+1+parkedDigestLen]
		if c, err := r.Cookie(spot.name(digest)); err == nil {
			http.SetCookie(w, &http.Cookie{Name: c.Name, Value: "", Path: spot.path, MaxAge: -1,
				HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteLaxMode})
			if parkedDigest(c.Value) == digest && p.handleValid(c.Value) {
				return next[:i] + c.Value + next[i+1+parkedDigestLen:]
			}
			return next
		}
		j := strings.Index(next[i+1:], parkedMarker)
		if j < 0 {
			break
		}
		i += 1 + j
	}
	return next
}

func (p *parkedCookies) handleValid(handle string) bool {
	_, err := p.handles.openParked(handle)
	return err == nil
}

// handleIn next 的查询参数里库签过、未过期的停车请求句柄; 没有返回空串。
// 只认签名对得上的: next 是浏览器带来的, 里面的别的值不可信。
func (p *parkedCookies) handleIn(next string) string {
	return handleInQuery(next, p.handleValid)
}
