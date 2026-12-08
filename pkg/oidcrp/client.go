package oidcrp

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
		cfg.CookiePrefix, cfg.CookiePath, cfg.CookieSecure)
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
// 调用方负责把浏览器送去这个地址。next 不合 SafeNext 时按空处理 (与 Start 相同),
// 回调时原样交回。
func (c *Client) Begin(w http.ResponseWriter, next string, opts AuthOptions) (string, error) {
	if !c.safeNext(next) {
		next = ""
	}
	fs, err := c.keeper.begin(w, next)
	if err != nil {
		return "", err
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

// Complete 处理 provider 的回调: 校验 state → 换票 → 验 id_token, 返回已验签的身份
// 与发起时的回跳目标。
//
// 不写响应体, 只可能写清除状态 cookie 的响应头; 成功与失败之后怎么回应由调用方决定。
// 失败一律返回 *CallbackError。
//
// 回调带 error 参数时 (用户取消, 或 provider 报错) 不消费状态: cookie 留着自然过期,
// 用户在 provider 那边退回去换个账号再继续, 回来时状态还在。
func (c *Client) Complete(w http.ResponseWriter, r *http.Request) (Result, error) {
	q := r.URL.Query()

	// provider 在回调里报告了错误: 用户取消, 或对方出了问题
	if e := q.Get("error"); e != "" {
		// 只有 access_denied 是"用户取消"; 其余 (server_error 等) 是上游失败。
		// 混为一谈的话, 调用方会对一次上游故障显示"你取消了登录"。
		reason := ReasonUpstream
		if e == errorAccessDenied {
			reason = ReasonCancelled
			c.log.Info("用户在上游取消或被拒绝", "error", e)
		} else {
			c.log.Warn("上游在回调中报告错误", "error", e)
		}
		// 仍要把回跳目标读出来 (peek 只验签不清除): 失败也是一种结局,
		// 得把用户送回他来的地方 —— 原生客户端尤其如此, 送错地方就等于
		// 让 App 的登录会话悬在那儿。读不出来就退化成空串。
		var next string
		if fs, err := c.keeper.peek(r, q.Get("state")); err == nil {
			next = fs.Next
		}
		return Result{}, &CallbackError{Reason: reason, Next: next, Err: fmt.Errorf("provider 在回调中报告 error=%q", e)}
	}

	// ⭐ 先验 state 再碰 code: state 校验是 CSRF 防线, 必须发生在任何
	// 有副作用的操作之前 (否则攻击者的 code 会先被拿去跟 provider 兑换)
	fs, err := c.keeper.finish(w, r, q.Get("state"))
	if err != nil {
		c.log.Warn("登录状态校验失败", "err", err)
		// 这里【拿不到】next —— 它本来就存在那个校验失败的 cookie 里。
		// 调用方只能落回默认目标; 原生客户端因此收不到回调 (已知降级)。
		return Result{}, &CallbackError{Reason: ReasonState, Err: err}
	}

	code := q.Get("code")
	if code == "" {
		c.log.Warn("provider 未返回授权码")
		return Result{}, &CallbackError{Reason: ReasonUpstream, Next: fs.Next, Err: errors.New("provider 未返回授权码")}
	}

	identity, err := c.provider.exchange(r.Context(), code, fs)
	if err != nil {
		c.log.Error("换取上游身份失败", "err", err)
		return Result{}, &CallbackError{Reason: ReasonUpstream, Next: fs.Next, Err: err}
	}
	return Result{Identity: identity, Next: fs.Next}, nil
}
