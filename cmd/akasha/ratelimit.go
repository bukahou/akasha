package main

import (
	"errors"
	"fmt"

	"github.com/bukahou/akasha/internal/config"
	"github.com/bukahou/akasha/internal/op"
	"github.com/bukahou/akasha/internal/ratelimit"
	"github.com/bukahou/akasha/internal/server"
)

// rateLimitRules 由配置推出的各类限流规则, 已校验。
type rateLimitRules struct {
	enabled bool
	maxKeys int
	// 按来源地址的四类 (划分见 server.SourceLimits)
	token, userinfo, public, browser ratelimit.Rule
	// 按 client_id (/token 与 /revoke, 核对 secret 之前)
	client ratelimit.Rule
}

var errRateLimitMaxKeys = errors.New("AKASHA_RATE_LIMIT_MAX_KEYS 必须至少为 1")

// rateLimitRulesFrom 校验限流配置。关掉限流时同样校验: 写错的数值不该因为暂时没用上
// 就悄悄留着, 等哪天打开时才炸。取值由 ratelimit.Rule 判定。
func rateLimitRulesFrom(c config.RateLimit) (rateLimitRules, error) {
	r := rateLimitRules{
		enabled:  c.RateLimitEnabled,
		maxKeys:  c.RateLimitMaxKeys,
		token:    ratelimit.Rule{Rate: c.TokenRate, Burst: c.TokenBurst},
		client:   ratelimit.Rule{Rate: c.ClientRate, Burst: c.ClientBurst},
		userinfo: ratelimit.Rule{Rate: c.UserinfoRate, Burst: c.UserinfoBurst},
		public:   ratelimit.Rule{Rate: c.PublicRate, Burst: c.PublicBurst},
		browser:  ratelimit.Rule{Rate: c.BrowserRate, Burst: c.BrowserBurst},
	}
	var errs []error
	for _, item := range []struct {
		prefix string
		rule   ratelimit.Rule
	}{
		{"AKASHA_RATE_LIMIT_TOKEN", r.token},
		{"AKASHA_RATE_LIMIT_CLIENT", r.client},
		{"AKASHA_RATE_LIMIT_USERINFO", r.userinfo},
		{"AKASHA_RATE_LIMIT_PUBLIC", r.public},
		{"AKASHA_RATE_LIMIT_BROWSER", r.browser},
	} {
		if err := item.rule.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s_RATE / %s_BURST: %w", item.prefix, item.prefix, err))
		}
	}
	if r.maxKeys < 1 {
		errs = append(errs, errRateLimitMaxKeys)
	}
	return r, errors.Join(errs...)
}

// build 建出限流器: 按来源地址的四类交给全局中间件, 按 client_id 的交给 op。
// 关掉时两者都是零值 (不限)。每个限流器超限时留痕, 日志里 limit 字段是下面的名字。
func (r rateLimitRules) build() (server.SourceLimits, ratelimit.Limiter, error) {
	if !r.enabled {
		return server.SourceLimits{}, nil, nil
	}
	var errs []error
	limiter := func(name string, rule ratelimit.Rule) ratelimit.Limiter {
		m, err := ratelimit.NewMemory(rule, r.maxKeys)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			return nil
		}
		return ratelimit.WithRejectionLog(m, name, nil)
	}
	limits := server.SourceLimits{
		// /token 与 /revoke 超限时回与协议其余错误同形的 JSON
		Token:    server.SourceLimit{Limiter: limiter("token-source", r.token), Reject: op.WriteRateLimited},
		Userinfo: server.SourceLimit{Limiter: limiter("userinfo-source", r.userinfo)},
		Public:   server.SourceLimit{Limiter: limiter("public-source", r.public)},
		Browser:  server.SourceLimit{Limiter: limiter("browser-source", r.browser)},
	}
	client := limiter("client", r.client)
	if err := errors.Join(errs...); err != nil {
		return server.SourceLimits{}, nil, err
	}
	return limits, client, nil
}
