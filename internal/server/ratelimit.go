package server

import (
	"net/http"
	"time"

	"github.com/bukahou/akasha/internal/ratelimit"
)

// SourceLimits 按来源地址限流的各类规则。某一类的 Limiter 为 nil 时这一类不限。
//
// 端点按"一次请求要服务端做多少事、正常流量长什么样"分成四类, 各自一份配额 ——
// 浏览器登录时点得再快, 也不该吃掉同一出口地址上后端换令牌的配额:
//
//	Token     POST /token、/revoke     后信道: 客户端认证 (可能是 bcrypt) + 查库。正常流量来自
//	                                   各应用的后端, 一个后端替它的全部用户换令牌, 来源地址集中
//	Userinfo  /userinfo                Bearer: 验签 + 查库。同样多来自应用后端
//	Public    /jwks、两份发现文档      公开、进程内取, 很便宜; 下游定期来取
//	Browser   其余全部                 /authorize、/login、/federation/*、/consent、/account/*、
//	                                   /end_session、/、/privacy, 以及没匹配上的路径。一次登录
//	                                   约 5–6 个请求; 同一出口地址 (公司、运营商 NAT) 后面可能有很多人
//
// 探针 (/healthz、/readyz、/health) 不限流: 被限住的探针会让编排系统误判实例不健康。
//
// 这里的路径与 op 注册的路由是两处 (本包不依赖 op); 新路由没列进来时落进 Browser 一类。
type SourceLimits struct {
	Token    SourceLimit
	Userinfo SourceLimit
	Public   SourceLimit
	Browser  SourceLimit
}

// SourceLimit 一类端点的规则。
type SourceLimit struct {
	Limiter ratelimit.Limiter
	// Reject 写超限的整个响应 (状态码 429、Retry-After、响应体); nil 时回纯文本。
	// /token 与 /revoke 要回与协议其余错误同形的 JSON, 由装配方注入。
	Reject func(w http.ResponseWriter, retryAfter time.Duration)
}

// forPath 这个路径归哪一类; 探针返回 nil (不限)。
func (l *SourceLimits) forPath(path string) *SourceLimit {
	switch path {
	case pathLive, pathReady, pathLiveAlias:
		return nil
	case "/token", "/revoke":
		return &l.Token
	case "/userinfo":
		return &l.Userinfo
	case "/jwks", "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server":
		return &l.Public
	}
	return &l.Browser
}

// RateLimitBySource 按来源地址限流 (分类见 SourceLimits)。来源地址取请求上下文里的
// (WithRequestInfo 已按可信代理规则解析过); IPv6 按 /64 计 (见 sourceKey)。
//
// 放在认证与读请求体之前: 被限的请求不花任何别的成本。
func RateLimitBySource(limits SourceLimits, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := limits.forPath(r.URL.Path)
		if limit == nil || limit.Limiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		source := peerAddress(r)
		if info := RequestInfoFrom(r.Context()); info != nil {
			source = info.Source
		}
		if quota := limit.Limiter.Take(r.Context(), sourceKey(source)); !quota.Allowed {
			reject := limit.Reject
			if reject == nil {
				reject = writeTooManyRequests
			}
			reject(w, quota.RetryAfter)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writeTooManyRequests 默认的超限响应: 429 + Retry-After, 纯文本, 不缓存。
func writeTooManyRequests(w http.ResponseWriter, retryAfter time.Duration) {
	h := w.Header()
	h.Set("Retry-After", ratelimit.RetryAfterHeader(retryAfter))
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte("too many requests; retry later"))
}

// Options 全局中间件的配置 (见 Wrap)。
type Options struct {
	// IssuerHTTPS issuer 是否 https (决定发不发 HSTS, 见 SecurityHeaders)
	IssuerHTTPS bool
	// Proxy 可信代理; nil = 来源地址就是连接的对端地址
	Proxy *TrustedProxy
	// Limits 按来源地址限流; 零值 = 不限
	Limits SourceLimits
	// Trace 追踪 (服务端 span) 的中间件, 包在 WithRequestInfo 里面一层; nil = 不追踪
	Trace func(http.Handler) http.Handler
}

// Wrap 给路由器按固定顺序包上全局中间件。由外到内:
//
//	WithRequestInfo    请求编号、来源地址进 ctx (之后每条日志都带上)
//	Trace              服务端 span (可选): 在请求信息之内 —— span 里要写解析出的来源与请求编号,
//	                   路由之后经 RequestInfo.OnRoute 写上路由; 在访问日志之外 —— 访问日志要带上 trace id
//	AccessLog          结束时记访问日志 (包住下面全部, 记得到 429 与崩溃兜底的 500)
//	SecurityHeaders    安全头 (每个响应都带, 含 429 与 500)
//	CORS               不依赖 cookie 的端点放行跨源 (429 也带上, 浏览器里的脚本才读得到)
//	Recover            崩溃兜底
//	RateLimitBySource  按来源地址限流 (在认证与读请求体之前)
//	LimitBody          请求体上限
//	RecordRoute        路由之后记下匹配上的路由模式
//	mux                各 feature 注册的路由
//
// 顺序是 G9 的「先限量, 再认证, 再做事」: 限流与请求体上限在任何 handler 之前;
// 按 client_id 的限流在 op 里、核对 secret 之前。
func Wrap(mux http.Handler, o Options) http.Handler {
	h := RecordRoute(mux)
	h = LimitBody(h)
	h = RateLimitBySource(o.Limits, h)
	h = Recover(h)
	h = CORS(h)
	h = SecurityHeaders(o.IssuerHTTPS, h)
	h = AccessLog(h)
	if o.Trace != nil {
		h = o.Trace(h)
	}
	return WithRequestInfo(o.Proxy, h)
}
