package rp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// upstreamTimeout 与 provider 通信的超时 (discovery / 换票 / 取 JWKS)。
//
// 不设的话会退回 http.DefaultClient 的"永不超时" —— provider 挂起时,
// 本应用的 goroutine 会跟着一起挂住, 而这发生在用户等待的请求路径上。
const upstreamTimeout = 10 * time.Second

// provider 封装与上游 OIDC provider 的全部交互。
//
// 它是本包唯一跟外部网络说话的地方 —— 其余部分都是本地计算。
type provider struct {
	metadata providerMetadata
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
	log      *slog.Logger

	userinfoClient  *http.Client
	userinfoTimeout time.Duration
}

// providerMetadata 发现文档里用到的内容 (别的内容变了不影响登录)。
type providerMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"` // 可以没有
	SigningAlgs           []string `json:"id_token_signing_alg_values_supported"`
	IssInResponse         bool     `json:"authorization_response_iss_parameter_supported"` // 授权响应会带 iss (RFC 9207)
}

// check 走完一次登录少不了的端点都在。
func (m providerMetadata) check() error {
	for _, e := range []struct{ name, value string }{
		{"authorization_endpoint", m.AuthorizationEndpoint}, {"token_endpoint", m.TokenEndpoint}, {"jwks_uri", m.JWKSURI},
	} {
		if e.value == "" {
			return fmt.Errorf("发现文档里没有 %s", e.name)
		}
	}
	return nil
}

func (m providerMetadata) equal(other providerMetadata) bool { return reflect.DeepEqual(m, other) }

// newProvider 拉取 discovery 文档并组装。
//
// 构造时就拉 discovery (而非首次登录时懒加载) 是有意的: 配置写错、网络不通、
// issuer 打错字这类问题应当在【启动时】暴露, 而不是等第一个用户来点登录。
func newProvider(ctx context.Context, cfg Config) (*provider, error) {
	client := &http.Client{Timeout: upstreamTimeout}
	ctx = oidc.ClientContext(ctx, client)

	// 文档里的 issuer 与 cfg.IssuerURL 不逐字节相同时, 这里就失败
	oidcProvider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("拉取 %s 的 discovery 文档失败: %w", cfg.IssuerURL, err)
	}
	var metadata providerMetadata
	if err := oidcProvider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("解析 %s 的 discovery 文档失败: %w", cfg.IssuerURL, err)
	}
	if err := metadata.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.IssuerURL, err)
	}

	return &provider{
		metadata: metadata,
		client:   client,
		log:      cfg.Logger,
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     oidcProvider.Endpoint(),
			Scopes:       cfg.Scopes,
		},
		// verifier 校验签名 / iss / aud / exp; nonce、azp、at_hash 需要在 exchange 里另行比对
		verifier:        oidcProvider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		userinfoClient:  newUserinfoClient(),
		userinfoTimeout: userinfoTimeout,
	}, nil
}

// authCodeURL 组装授权页地址。
//
// 发出去的是 S256(verifier), verifier 本身留在状态 cookie 里。
// opts 里没给的参数不发 (不发空的 prompt=: 空值与不带在 provider 看来未必等价)。
func (p *provider) authCodeURL(fs *flowState, opts AuthOptions) string {
	params := []oauth2.AuthCodeOption{
		oidc.Nonce(fs.Nonce),
		oauth2.S256ChallengeOption(fs.Verifier),
	}
	if opts.Prompt != "" {
		params = append(params, oauth2.SetAuthURLParam("prompt", opts.Prompt))
	}
	return p.oauth.AuthCodeURL(fs.State, params...)
}

// exchange 后信道换票: code → provider 的 token → 验 id_token → 翻译成 Identity。
//
// 这一步是服务器直连 provider, client_secret 不经过浏览器。
func (p *provider) exchange(ctx context.Context, code string, fs *flowState) (Identity, error) {
	var zero Identity
	// 回调请求自带的 ctx 里没有我们那个带超时的 client, 这里补上 ——
	// 否则换票与验签时的出站请求会退回无超时的 http.DefaultClient
	ctx = oidc.ClientContext(ctx, p.client)

	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(fs.Verifier))
	if err != nil {
		return zero, fmt.Errorf("兑换 code 失败: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return zero, errors.New("provider 响应中缺少 id_token")
	}

	// 验签 + iss/aud/exp。go-oidc 内部按 kid 从 provider 的 JWKS 取公钥
	idToken, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return zero, fmt.Errorf("校验 id_token 失败: %w", err)
	}

	// ⭐ nonce 必须由调用方比对: verifier 不知道本次流程发出的是哪个 nonce。
	// 少了这一步, 一张从别处拿到的合法 id_token 就能拿来冒充该用户登录。
	if idToken.Nonce != fs.Nonce {
		return zero, errors.New("id_token 的 nonce 与本次流程不匹配")
	}

	// at_hash 有就核对 (OIDC Core §3.1.3.8): access token 要是同一次签出来的那张 —— 下面拿它去取 /userinfo
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
			return zero, fmt.Errorf("access token 与 id_token 对不上: %w", err)
		}
	}
	var raw map[string]json.RawMessage
	if err := idToken.Claims(&raw); err != nil {
		return zero, fmt.Errorf("解析 id_token claims 失败: %w", err)
	}
	// azp 有就必须是自己 (OIDC Core §3.1.3.7 第 5 步): 受众里有我, 但令牌是签给别的客户端的, 不认
	if azp, ok := raw["azp"]; ok && stringClaim(azp) != p.oauth.ClientID {
		return zero, errors.New("id_token 的 azp 不是本应用")
	}
	// sub 是唯一的身份键, 缺了它这次登录没有意义
	if idToken.Subject == "" {
		return zero, errors.New("id_token 缺少 sub")
	}

	profile := profileClaimsOf(raw)
	incomplete := false
	if profile.missing() && p.metadata.UserinfoEndpoint != "" {
		more, err := p.fetchUserinfo(ctx, token, idToken.Subject)
		if err != nil {
			// 资料只用来展示: 取不到时登录照常, 只标明没取全 (调用方不拿空值覆盖以前存下的)
			p.log.WarnContext(ctx, "取上游的 userinfo 失败, 这次的资料不全", "err", err)
			incomplete = true
		}
		profile = profile.filledFrom(more)
	}
	return Identity{
		Subject:           idToken.Subject,
		Email:             profile.email,
		EmailVerified:     profile.emailVerified,
		Name:              profile.name,
		PreferredUsername: profile.preferredUsername,
		Picture:           profile.picture,
		ProfileIncomplete: incomplete,
	}, nil
}
