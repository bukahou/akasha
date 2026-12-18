package federation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/rp"
)

// OIDCProvider 走标准 OIDC 的上游。协议部分 (状态 cookie、换票、验 id_token) 由
// pkg/idp/rp 的 Client 完成。
//
// # 发现文档在后台取
//
// 构造时不访问网络。上游的发现文档由 Discover (一次) 与 RunDiscovery (取到为止,
// 有节制地重试) 去取; 取到之前这个上游不可用: Begin 返回 ErrUpstreamUnavailable,
// Ready 报未就绪。本服务其余端点 (/token、/jwks、/userinfo、刷新) 不依赖上游,
// 照常工作 —— 上游或出站网络抖动时, 重启中的实例不会因此起不来。
type OIDCProvider struct {
	name string
	// identityKey 交给账号存储的上游身份键 (UpstreamIdentity.Provider)
	identityKey string
	cfg         rp.Config
	// prompt 发给这个上游授权页的 prompt (空 = 不带)
	prompt string

	client atomic.Pointer[rp.Client]
	retry  retryPolicy
	log    *slog.Logger
}

// retryPolicy 取发现文档失败后的重试间隔: 从 initial 起每次翻倍, 不超过 max。
type retryPolicy struct {
	initial time.Duration
	max     time.Duration
}

// discoveryRetry 默认的重试间隔。上游恢复后最多再等 max 才重新可用;
// 失败期间每个实例的出站请求不多于每分钟一次。
var discoveryRetry = retryPolicy{initial: time.Second, max: time.Minute}

// 留痕日志的事件名 (固定, 便于检索)。
const (
	// eventUpstreamDiscoveryFailed 取上游的发现文档失败, 稍后重试
	eventUpstreamDiscoveryFailed = "federation.discovery_failed"
	// eventUpstreamReady 取到了上游的发现文档, 这个上游可以用了
	eventUpstreamReady = "federation.upstream_ready"
)

// oidcSettings 一个 OIDC 上游的构造参数。
type oidcSettings struct {
	name        string
	identityKey string
	issuerURL   string
	// redirectURL 给上游登记的回调地址 (由 CallbackURL 生成)
	redirectURL  string
	clientID     string
	clientSecret string
	scopes       []string
	// prompt 发给上游授权页的 prompt (空 = 不带)
	prompt string

	cookieSecret string
	cookiePrefix string
	cookiePath   string
	cookieSecure bool
	flowTTL      time.Duration
	safeNext     func(next string) bool
	logger       *slog.Logger
}

// OIDCSettings 一个标准 OIDC 上游的部署参数。
type OIDCSettings struct {
	// Name 上游在 URL 路径里的名字 (见 Provider.Name); IdentityKey 为空时也是上游身份键
	Name string
	// IdentityKey 交给账号存储的上游身份键 (UpstreamIdentity.Provider, 例如 federated_identities.provider 列;
	// 也参与 internal_id 的派生)。空 = Name
	IdentityKey string
	// IssuerURL 上游的 issuer; 它的发现文档据此取得
	IssuerURL    string
	ClientID     string
	ClientSecret string
	// Scopes 向上游要的范围
	Scopes []string
	// Prompt 发给上游授权页的 prompt (空 = 不带)
	Prompt string
	// Issuer 本服务自己的 issuer; 给上游登记的回调地址由它、Mount 与 Name 生成 (见 CallbackURLAt)
	Issuer string
	// Mount 联邦端点挂在哪个路径前缀下 (空串 = 根)
	Mount string
	// RedirectURL 给上游登记的回调地址; 空 = 由 Issuer、Mount 与 Name 推出 (推荐)。显式给出时它的
	// scheme 与主机必须与 Issuer 相同, 否则构造失败 (回调落不到本服务上, 登录永远走不完)
	RedirectURL string
	// CookieSecret 往返状态 cookie 的签名密钥 (经 HKDF 派生后才使用)
	CookieSecret string
	// CookiePrefix 状态 cookie 名的前缀; 空 = DefaultCookiePrefix
	CookiePrefix string
	// CookiePath 状态 cookie 的 Path; 空 = CookiePath(Mount) (只随联邦端点发送)
	CookiePath string
	// CookieSecure 状态 cookie 是否只走 https
	CookieSecure bool
	// FlowTTL 一次往返的有效期
	FlowTTL time.Duration
	// SafeNext 回跳目标的判据, 与 Handler 用的是同一个
	SafeNext func(next string) bool
	// Logger 这个上游的日志 (带上 provider 字段); nil = 构造时的 slog.Default()
	Logger *slog.Logger
}

// NewOIDCProvider 构造一个标准 OIDC 上游。不访问网络 (发现文档由 Discover / RunDiscovery 去取);
// 配置错误在这里就返回。
func NewOIDCProvider(s OIDCSettings) (*OIDCProvider, error) {
	redirectURL, err := redirectURLOf(s)
	if err != nil {
		return nil, err
	}
	path := s.CookiePath
	if path == "" {
		path = CookiePath(s.Mount)
	}
	return newOIDCProvider(oidcSettings{
		name:         s.Name,
		identityKey:  s.IdentityKey,
		issuerURL:    s.IssuerURL,
		redirectURL:  redirectURL,
		clientID:     s.ClientID,
		clientSecret: s.ClientSecret,
		scopes:       s.Scopes,
		prompt:       s.Prompt,
		cookieSecret: s.CookieSecret,
		cookiePrefix: s.CookiePrefix,
		cookiePath:   path,
		cookieSecure: s.CookieSecure,
		flowTTL:      s.FlowTTL,
		safeNext:     s.SafeNext,
		logger:       s.Logger,
	})
}

// errRedirectHost 显式给的回调地址不在本服务上。
var errRedirectHost = errors.New("上游的回调地址与 issuer 的 scheme 或主机不同")

// redirectURLOf 给上游登记的回调地址: 显式给的先核对 scheme 与主机和 issuer 相同, 没给的由 issuer、
// 前缀与名字推出。
func redirectURLOf(s OIDCSettings) (string, error) {
	if s.RedirectURL == "" {
		return CallbackURLAt(s.Issuer, s.Mount, s.Name)
	}
	got, err := url.Parse(s.RedirectURL)
	if err != nil {
		return "", fmt.Errorf("上游 %s 的回调地址不合法: %w", s.Name, err)
	}
	issuer, err := url.Parse(s.Issuer)
	if err != nil {
		return "", fmt.Errorf("issuer 不合法: %w", err)
	}
	if got.Scheme != issuer.Scheme || !strings.EqualFold(got.Host, issuer.Host) {
		return "", fmt.Errorf("%w: 上游 %s 的回调地址在 %s://%s, issuer 在 %s://%s", errRedirectHost, s.Name,
			got.Scheme, got.Host, issuer.Scheme, issuer.Host)
	}
	return s.RedirectURL, nil
}

// newOIDCProvider 校验配置并构造; 不访问网络。配置错误 (凭证、cookie 密钥为空) 在这里
// 就返回 —— 那种错误重试多少次也不会好, 应当让启动失败。
func newOIDCProvider(s oidcSettings) (*OIDCProvider, error) {
	if s.clientID == "" || s.clientSecret == "" {
		return nil, fmt.Errorf("%s client 凭证为空", s.name)
	}
	if s.cookieSecret == "" {
		return nil, errors.New("联邦状态 cookie 的签名密钥为空")
	}
	if s.safeNext == nil {
		return nil, errors.New("缺少回跳目标判据")
	}
	// 没给的取默认: 身份键 = 名字; cookie 名前缀 DefaultCookiePrefix; Path 只随挂在根下的联邦端点发送
	if s.identityKey == "" {
		s.identityKey = s.name
	}
	if s.cookiePrefix == "" {
		s.cookiePrefix = DefaultCookiePrefix
	}
	if s.cookiePath == "" {
		s.cookiePath = pathPrefix
	}
	base := s.logger
	if base == nil {
		base = slog.Default()
	}
	log := base.With("provider", s.name)
	return &OIDCProvider{
		name:        s.name,
		identityKey: s.identityKey,
		cfg: rp.Config{
			IssuerURL:    s.issuerURL,
			ClientID:     s.clientID,
			ClientSecret: s.clientSecret,
			RedirectURL:  s.redirectURL,
			Scopes:       s.scopes,
			// 状态 cookie 的密钥由 rp 经 HKDF 派生, 与原始密钥数学上独立
			CookieSecret: s.cookieSecret,
			CookiePrefix: s.cookiePrefix,
			CookiePath:   s.cookiePath,
			CookieSecure: s.cookieSecure,
			FlowTTL:      s.flowTTL,
			// 与 Handler 在发起前用的是同一个判据: 两处判据不同会让合法的 next 被清空
			SafeNext: s.safeNext,
			Logger:   log,
		},
		prompt: s.prompt,
		retry:  discoveryRetry,
		log:    log,
	}, nil
}

func (p *OIDCProvider) Name() string { return p.name }

// Ready 取到发现文档之前返回 ErrUpstreamUnavailable。
func (p *OIDCProvider) Ready() error {
	if p.client.Load() == nil {
		return ErrUpstreamUnavailable
	}
	return nil
}

// Discover 取一次上游的发现文档; 已经取到过就什么都不做。ctx 约束这一次请求。
func (p *OIDCProvider) Discover(ctx context.Context) error {
	if p.client.Load() != nil {
		return nil
	}
	c, err := rp.NewClient(ctx, p.cfg)
	if err != nil {
		return err
	}
	if p.client.CompareAndSwap(nil, c) {
		p.log.InfoContext(ctx, "上游就绪", "event", eventUpstreamReady)
	}
	return nil
}

// RunDiscovery 取发现文档直到成功, 或 ctx 取消。失败后按 retry 退避再试, 每次失败留痕。
// 已经取到过就立即返回。
func (p *OIDCProvider) RunDiscovery(ctx context.Context) {
	delay := p.retry.initial
	for attempt := 1; ; attempt++ {
		err := p.Discover(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		p.log.WarnContext(ctx, "取上游的发现文档失败, 稍后重试; 在此之前用这个上游登录不可用",
			"event", eventUpstreamDiscoveryFailed, "attempt", attempt, "retry_in", delay.String(), "err", err)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(delay*2, p.retry.max)
	}
}

// Begin 见 Provider。
func (p *OIDCProvider) Begin(w http.ResponseWriter, next string) (string, error) {
	c := p.client.Load()
	if c == nil {
		return "", ErrUpstreamUnavailable
	}
	return c.Begin(w, next, rp.AuthOptions{Prompt: p.prompt})
}

// reasonFromRP rp 的原因码 → 本包的原因码 (登录页的文案按后者映射)。
var reasonFromRP = map[string]string{
	rp.ReasonCancelled: ReasonCancelled,
	rp.ReasonState:     ReasonState,
	rp.ReasonUpstream:  ReasonUpstream,
}

// Complete 见 Provider。日志由 rp 记 (带 provider 字段), 这里不重复。
func (p *OIDCProvider) Complete(w http.ResponseWriter, r *http.Request) (account.UpstreamIdentity, string, error) {
	var zero account.UpstreamIdentity
	c := p.client.Load()
	if c == nil {
		// 发现文档还没取到, 状态 cookie 也就解不开: 拿不到 next
		return zero, "", &CallbackFailure{Reason: ReasonUnavailable, Err: ErrUpstreamUnavailable}
	}
	res, err := c.Complete(w, r)
	if err != nil {
		var ce *rp.CallbackError
		if errors.As(err, &ce) {
			reason, ok := reasonFromRP[ce.Reason]
			if !ok {
				reason = ReasonUpstream
			}
			return zero, "", &CallbackFailure{Reason: reason, Next: ce.Next, Err: ce.Err}
		}
		return zero, "", &CallbackFailure{Reason: ReasonUpstream, Err: err}
	}
	return account.UpstreamIdentity{
		Provider: p.identityKey,
		// 上游若是 public subject type (Google 是): 同一账号对任何 client 都是这个值, 且永不重分配。
		// akasha 的 internal_id 由它派生, 因此删库重建后仍能算出同一个身份。
		Subject:       res.Identity.Subject,
		Email:         res.Identity.Email,
		EmailVerified: res.Identity.EmailVerified,
		Name:          res.Identity.Name,
		AvatarURL:     res.Identity.Picture,
	}, res.Next, nil
}

var _ Provider = (*OIDCProvider)(nil)
