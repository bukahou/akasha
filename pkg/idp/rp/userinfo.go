package rp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

// OIDC Core §5.4: 上游可以只在 /userinfo 里给邮箱与名字, 不放进 id_token。id_token 里没有时才去取一次。
//
// 取回来的只用来补展示用的资料: 认人只看 id_token。没有签名的响应也不要紧 —— 它是用这次的 access token 从上游直接
// 取的 (TLS), 而且编号必须与 id_token 的逐字节相同才用 (§5.3.2: 防止别人的 access token 被换进来)。

const (
	// userinfoTimeout 取一次的总时限: 用户正等着登录, 取不到就不要资料了
	userinfoTimeout = 5 * time.Second
	// maxUserinfoBytes 响应体的上限
	maxUserinfoBytes = 256 << 10
	// maxUserinfoRedirects 同一个主机上最多跟几次跳转
	maxUserinfoRedirects = 3
)

var (
	errUserinfoTooLarge = errors.New("响应体过大")
	errUserinfoSubject  = errors.New("编号与 id_token 的不同")
	errUserinfoRedirect = errors.New("跳到了别的主机")
)

// newUserinfoClient 取 /userinfo 用的 client: 只跟同一个协议、同一个主机上的跳转 (请求带着用户的 access token)。
func newUserinfoClient() *http.Client {
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if first := via[0].URL; req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
			return errUserinfoRedirect
		}
		if len(via) > maxUserinfoRedirects {
			return errors.New("跳转次数过多")
		}
		return nil
	}}
}

// fetchUserinfo 用这次的 access token 取资料。subject 是 id_token 里的编号。
//
// 不用 go-oidc 的 Provider.UserInfo: 它没有大小上限, 展示字段的类型不对 (例如 email_verified 是 null) 就整个失败。
func (p *provider) fetchUserinfo(ctx context.Context, token *oauth2.Token, subject string) (profileClaims, error) {
	var none profileClaims
	ctx, cancel := context.WithTimeout(ctx, p.userinfoTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.metadata.UserinfoEndpoint, nil)
	if err != nil {
		return none, err
	}
	req.Header.Set("Accept", "application/json")
	token.SetAuthHeader(req)
	resp, err := p.userinfoClient.Do(req)
	if err != nil {
		return none, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("上游回了 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserinfoBytes+1))
	if err != nil {
		return none, err
	}
	if len(body) > maxUserinfoBytes {
		return none, errUserinfoTooLarge
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return none, errors.New("响应不是 JSON 对象")
	}
	if got := stringClaim(raw["sub"]); got == "" || got != subject {
		return none, errUserinfoSubject
	}
	return profileClaimsOf(raw), nil
}

// missing 有没有要去 /userinfo 补的: 没有邮箱, 或没有名字。
func (c profileClaims) missing() bool { return c.email == "" || c.name == "" }

// filledFrom 用 other 补上 c 里没有的; 已经有的不动。邮箱与「是否验证过」总是同一处来的一对。
func (c profileClaims) filledFrom(other profileClaims) profileClaims {
	if c.email == "" {
		c.email, c.emailVerified = other.email, other.emailVerified
	}
	if c.name == "" {
		c.name = other.name
	}
	if c.preferredUsername == "" {
		c.preferredUsername = other.preferredUsername
	}
	if c.picture == "" {
		c.picture = other.picture
	}
	return c
}
