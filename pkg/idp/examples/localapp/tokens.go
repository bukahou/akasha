package localapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 应用自己的 access 令牌: 库管的会话 (localaccount.Sessions) 只管 refresh 的轮换与吊销, access 由应用签
// (Config.IssueAccess)。这里是 RS256 的 JWT, 用库的 keys.Signer 签、keys.Verifier 验。
//
//   - 签名私钥每次启动新生成、只在内存里: 重启后旧的 access 一律验不过, 客户端用 refresh 续一次即可。
//     多个副本要共用一把 (或各自公布公钥) 时, 私钥按 keys 包的做法保管
//   - sub 是应用自己的用户编号: 这张令牌只给本应用自己的接口用 (aud = 本应用), 不交给别的应用
//   - 每次请求按 iat 查吊销纪元 (RevocationChecker): 改口令、改邮箱、找回、管理员踢人、注销之后, 已签出的 access 立即失效

// accessTokenType JOSE 头部的 typ: 不同用途的令牌用不同的 typ, 验的时候拒绝拿错用途的。
const accessTokenType = "at+jwt"

type accessTokens struct {
	issuer   string
	ttl      time.Duration
	now      func() time.Time
	signer   *keys.Signer
	verifier *keys.Verifier
	revoked  *localaccount.RevocationChecker
}

func newAccessTokens(issuer string, ttl time.Duration, now func() time.Time) (*accessTokens, error) {
	private, err := keys.GenerateSigningKey()
	if err != nil {
		return nil, fmt.Errorf("localapp: 生成 access 令牌的签名私钥: %w", err)
	}
	signer, err := keys.NewSigner(private)
	if err != nil {
		return nil, err
	}
	verifier, err := keys.NewVerifier(&private.PublicKey, nil)
	if err != nil {
		return nil, err
	}
	return &accessTokens{issuer: issuer, ttl: ttl, now: now, signer: signer, verifier: verifier}, nil
}

// accessClaims access 令牌的内容。认证信息 (方式、等级、时刻) 随令牌走: 敏感操作时应用把它还原成
// localaccount.Authentication 交给库当凭证。
type accessClaims struct {
	Issuer    string   `json:"iss"`
	Audience  string   `json:"aud"`
	Subject   string   `json:"sub"`
	SessionID string   `json:"sid"`
	IssuedAt  int64    `json:"iat"`
	Expires   int64    `json:"exp"`
	AuthTime  int64    `json:"auth_time"`
	AMR       []string `json:"amr"`
	Methods   []string `json:"methods"`
	Level     int      `json:"level"`
}

// issue 签一张 access 令牌 (localaccount.IssueAccess 的形状): iat 用库给的 issuedAt (吊销纪元按它判)。
func (t *accessTokens) issue(_ context.Context, s localaccount.SessionInfo, issuedAt time.Time) (string, time.Time, error) {
	expires := t.now().Add(t.ttl)
	methods := make([]string, len(s.Auth.Methods))
	for i, m := range s.Auth.Methods {
		methods[i] = string(m)
	}
	// keys.Signer 收的是 claims 的 map; 字段按上面的结构写 (map 的字面量直接满足它的类型)
	token, err := t.signer.SignClaims(accessTokenType, map[string]any{
		"iss": t.issuer, "aud": t.issuer, "sub": string(s.UserID), "sid": s.SessionID,
		"iat": issuedAt.Unix(), "exp": expires.Unix(), "auth_time": s.Auth.At.Unix(),
		"amr": s.Auth.AMR, "methods": methods, "level": int(s.Auth.Level),
	})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("localapp: 签 access 令牌: %w", err)
	}
	return token, time.Unix(expires.Unix(), 0).UTC(), nil
}

// principal 一张验过的 access 令牌代表的人与会话。
type principal struct {
	SessionID string
	IssuedAt  time.Time
	Auth      localaccount.Authentication
}

var errInvalidToken = errors.New("access 令牌无效、过期或已吊销")

// verify 验签名 (只认 RS256)、有效期、typ、iss、aud, 再按 iat 查吊销纪元。
func (t *accessTokens) verify(ctx context.Context, raw string) (principal, error) {
	tok, err := t.verifier.VerifyToken(ctx, raw)
	if err != nil {
		return principal{}, errInvalidToken
	}
	if typ, _ := tok.Header["typ"].(string); typ != accessTokenType {
		return principal{}, errInvalidToken
	}
	// 验过签名之后再按自己的结构解出内容 (这个模块不直接引用 JWT 库)
	payload, err := json.Marshal(tok.Claims)
	if err != nil {
		return principal{}, errInvalidToken
	}
	var c accessClaims
	if err := json.Unmarshal(payload, &c); err != nil || c.Issuer != t.issuer || c.Audience != t.issuer || c.Subject == "" || c.SessionID == "" {
		return principal{}, errInvalidToken
	}
	p := principal{SessionID: c.SessionID, IssuedAt: time.Unix(c.IssuedAt, 0).UTC(), Auth: localaccount.Authentication{
		UserID: account.UserID(c.Subject), At: time.Unix(c.AuthTime, 0).UTC(), AMR: c.AMR, Level: localaccount.AssuranceLevel(c.Level),
	}}
	for _, m := range c.Methods {
		p.Auth.Methods = append(p.Auth.Methods, localaccount.MethodKind(m))
	}
	if t.revoked.IsRevoked(ctx, p.Auth.UserID, p.IssuedAt) {
		return principal{}, errInvalidToken
	}
	return p, nil
}

// reissue 给同一条会话重签一张 access (改邮箱、改口令之后, 留下的这台设备按库给的 ReissueAt 重签:
// 吊销纪元推到了那一刻, 早于它签发的令牌一律失效)。
func (t *accessTokens) reissue(ctx context.Context, p principal, at time.Time) (string, time.Time, error) {
	return t.issue(ctx, localaccount.SessionInfo{SessionID: p.SessionID, UserID: p.Auth.UserID, Auth: p.Auth}, at)
}
