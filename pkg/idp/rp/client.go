package rp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

// Client 跑完一次登录的协议: 生成并保管往返状态、换票、验 id_token ——
// 但不管怎么回应浏览器。
//
// Flow 建在它上面, 是两个现成的 handler。需要自己决定回应方式的调用方直接用 Client:
// 每次登录附加不同的授权参数 (AuthOptions), 拿到身份之后由自己写响应。
// 两者走的是同一套状态与校验, 安全上的三条 (见包注释) 对两者一样成立。
type Client struct {
	provider *provider
	keeper   *stateKeeper
	safeNext func(next string) bool
	log      *slog.Logger
}

// NewClient 构造 Client。与 New 一样会立即拉取 provider 的 discovery 文档,
// 失败返回错误。
//
// 只用 cfg 里与协议、状态 cookie 有关的项 (以及 SafeNext、Logger);
// OnAuthenticated 与 OnError 是 Flow 的回应方式, 这里不用。
func NewClient(ctx context.Context, cfg Config) (*Client, error) {
	applyDefaults(&cfg)
	return newClient(ctx, cfg)
}

// newClient 用已补过默认值的 cfg 构造。先建状态保管 (空密钥在这里就失败, 不必先访问网络)。
func newClient(ctx context.Context, cfg Config) (*Client, error) {
	keeper, err := newStateKeeper(cfg.CookieSecret, cfg.FlowTTL,
		cfg.CookiePrefix, cfg.CookiePath, cfg.CookieSecure, cfg.Upstream)
	if err != nil {
		return nil, err
	}
	p, err := newProvider(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Client{provider: p, keeper: keeper, safeNext: cfg.SafeNext, log: cfg.Logger}, nil
}

// AuthOptions 一次登录随请求变化的授权参数。零值 = 不附加任何参数 (与 Flow.Start 相同)。
type AuthOptions struct {
	// Prompt 原样作为 prompt 参数发给 provider (OIDC Core §3.1.2.1); 空 = 不发。
	Prompt string
}

// Begin 发起一次登录: 生成状态、写入状态 cookie, 返回 provider 授权页的地址。
//
// 调用方负责把浏览器送去这个地址。next 不合 SafeNext, 或长到往返 cookie 放不进浏览器的上限时按空处理,
// 别的回调时原样交回。
func (c *Client) Begin(w http.ResponseWriter, next string, opts AuthOptions) (string, error) {
	if !c.safeNext(next) {
		next = ""
	}
	fs, err := c.keeper.begin(w, next)
	if err != nil {
		return "", err
	}
	if fs.Next != next {
		c.log.Info("回跳目标太长, 往返 cookie 放不下, 登录之后回默认页", "next_bytes", len(next))
	}
	return c.provider.authCodeURL(fs, opts), nil
}

// CallbackError Complete 没能换到身份。
type CallbackError struct {
	// Reason 稳定的原因码 (Reason* 常量之一), 调用方据此决定给用户看什么
	Reason string
	// Next 本次流程的回跳目标 (已过 SafeNext); 上下文丢失时为空串
	Next string
	// Err 具体原因, 只供日志, 不要显示给用户
	Err error
}

func (e *CallbackError) Error() string {
	return fmt.Sprintf("登录未完成 (%s): %v", e.Reason, e.Err)
}

func (e *CallbackError) Unwrap() error { return e.Err }

// SameDiscovery 两个 Client 取到的发现文档里, 登录用得到的内容是否相同 (端点、公钥地址、签名算法、回调带不带 iss)。
// 定期重取发现文档的调用方据此决定要不要换: 没变就留着旧的, 它已经缓存了验签的公钥。
func (c *Client) SameDiscovery(other *Client) bool {
	return other != nil && c.provider.metadata.equal(other.provider.metadata)
}

// Complete 处理 provider 的回调: 校验 state → 核对 iss → 换票 → 验 id_token, 返回已验签的身份
// 与发起时的回跳目标。
//
// 不写响应体, 只可能写清除状态 cookie 的响应头; 成功与失败之后怎么回应由调用方决定。
// 失败一律返回 *CallbackError。
//
// 不管结果如何, 状态都只用这一次 (cookie 清掉): 回调带 error 参数时 (用户取消, 或 provider 报错) 也一样,
// 再试要重新发起。
func (c *Client) Complete(w http.ResponseWriter, r *http.Request) (Result, error) {
	q := r.URL.Query()

	// ⭐ 先验 state 再看别的: 它证明这个回调是这个浏览器发起的那一次, 必须发生在任何
	// 有副作用的操作之前 (否则攻击者的 code 会先被拿去跟 provider 兑换)。报告错误的回调
	// (error=…) 同样先验: 否则任何网站都能让访客看到"你取消了登录"
	fs, err := c.keeper.finish(w, r, q.Get("state"))
	if err != nil {
		c.log.Warn("登录状态校验失败", "err", err)
		// 这里【拿不到】next —— 它本来就存在那个校验失败的 cookie 里。
		// 调用方只能落回默认目标; 原生客户端因此收不到回调 (已知降级)。
		return Result{}, &CallbackError{Reason: ReasonState, Err: err}
	}

	// RFC 9207 §2.4: 回调带了 iss 就必须逐字节等于这个 provider 的 issuer (发现文档里的那个),
	// 否则它是别的授权服务器发来的 (混淆攻击), 里面的 code 不能交给这个 provider
	for _, iss := range q["iss"] {
		if iss != c.provider.metadata.Issuer {
			c.log.Warn("回调里的 iss 不是这个 provider", "iss", iss)
			return Result{}, &CallbackError{Reason: ReasonState, Next: fs.Next, Err: errors.New("回调里的 iss 不是这个 provider")}
		}
	}

	// provider 在回调里报告了错误: 用户取消, 或对方出了问题。
	// 只有 access_denied 是"用户取消"; 其余 (server_error 等) 是上游失败。
	// 混为一谈的话, 调用方会对一次上游故障显示"你取消了登录"。
	if e := q.Get("error"); e != "" {
		reason := ReasonUpstream
		if e == errorAccessDenied {
			reason = ReasonCancelled
			c.log.Info("用户在上游取消或被拒绝", "error", e)
		} else {
			c.log.Warn("上游在回调中报告错误", "error", e)
		}
		return Result{}, &CallbackError{Reason: reason, Next: fs.Next, Err: fmt.Errorf("provider 在回调中报告 error=%q", e)}
	}

	code := q.Get("code")
	if code == "" {
		c.log.Warn("provider 未返回授权码")
		return Result{}, &CallbackError{Reason: ReasonUpstream, Next: fs.Next, Err: errors.New("provider 未返回授权码")}
	}
	// RFC 9207 §2.4: 发现文档声明了授权响应会带 iss, 却没带: 分不清 code 是不是这个 provider 发的, 不拿去兑换。
	// 只管带 code 的回调: 有的 provider 声明了, 报错时却不带 (用户取消也是报错); 那里没有 code 可以错交
	if len(q["iss"]) == 0 && c.provider.metadata.IssInResponse {
		c.log.Warn("provider 声明了回调会带 iss, 这次没带")
		return Result{}, &CallbackError{Reason: ReasonState, Next: fs.Next, Err: errors.New("provider 声明了回调会带 iss, 这次没带")}
	}

	identity, err := c.provider.exchange(r.Context(), code, fs)
	if err != nil {
		c.log.Error("换取上游身份失败", "err", err)
		return Result{}, &CallbackError{Reason: ReasonUpstream, Next: fs.Next, Err: err}
	}
	return Result{Identity: identity, Next: fs.Next}, nil
}
