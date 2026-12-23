// Package audit 事件通知: 上游登录、同意、签发令牌时告诉应用 (审计用)。
//
// 事件里只有「谁、对哪个客户端与资源、做了什么」: ⛔ 没有令牌、授权码、密钥、cookie 的值,
// 也没有内部稳定键 (internal_id) 与 pairwise sub。用户编号是应用自己的 (account.UserID),
// 本来就在应用的库里。
//
// 同步调用: 在产生事件的那个请求里、动作做完之后调 (授权码签出之后、令牌响应写出之前, 同意记下之后……),
// 所以事件一定对应已经发生的事。观察者要尽快返回 —— 它慢, 这个请求就跟着慢; 要做重活
// (写远端、发消息) 自己转到后台。观察者 panic 时由 Notify 拦下并记一条日志, 授权流程照常走完。
package audit

import (
	"context"
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// Kind 事件的种类。
type Kind string

const (
	// UpstreamSignedIn 经上游登录成功 (Provider、UserID; Created = 这次新建了账号)
	UpstreamSignedIn Kind = "upstream.signed_in"
	// UpstreamFailed 上游登录没成功 (Provider、Reason; 账号不可用、不准建号时也有 UserID 以外的字段)
	UpstreamFailed Kind = "upstream.failed"
	// ConsentGranted 用户同意了一次授权, 同意已记下 (UserID、ClientID、Resource、Scope)
	ConsentGranted Kind = "consent.granted"
	// ConsentDenied 用户拒绝了一次授权 (UserID、ClientID、Resource、Scope)。Reason 空 = 用户自己拒绝;
	// ReasonAccountDisabled = 用户点了拒绝, 而账号这时已不可用 (回投的说明是账号停用)
	ConsentDenied Kind = "consent.denied"
	// ConsentRevoked 用户收回了对一个 (客户端, 资源) 的授权 (UserID、ClientID、Resource)
	ConsentRevoked Kind = "consent.revoked"
	// SessionEnded 内置形: RP 发起的登出合规, 库调了应用的登出钩子 (UserID 经 id_token_hint 认出, 可空;
	// ClientID)。Reason 空 = 应用处理成功; ReasonHookFailed = 应用的处理出错或 panic (登出流程照常完成)
	SessionEnded Kind = "session.ended"
	// TokenIssued 签出了令牌 (UserID、ClientID、Resource、Scope; Grant = authorization_code 或 refresh_token)
	TokenIssued Kind = "token.issued"
	// TokenCodeReplayDetected 用过的授权码又被拿来兑换: 由它签出的 refresh 已整组作废 (ClientID = 它签给的那个客户端、
	// Resource、Count = 作废条数)。不带 UserID。偶尔一条多半是客户端重试, 成批出现就是授权码泄漏了
	TokenCodeReplayDetected Kind = "token.code_replay_detected"
	// TokenRefreshReplayDetected 用过的 refresh 又被拿来续期, 整组已作废; 字段同 TokenCodeReplayDetected。
	// 同一张同时续两次、没收到响应就重试也会触发 (没开重用宽限时)
	TokenRefreshReplayDetected Kind = "token.refresh_replay_detected"
	// BackgroundTaskPanicked Engine.Run 的一个后台任务 panic 了, 已拦下、退避之后重启 (Reason = 任务: janitor、
	// public_keys、upstream_discovery; 上游发现的任务带 Provider)。多半是宿主给的实现 (Records 等) 里的缺陷。
	// 算降级 (Degraded); 调用栈只在日志里
	BackgroundTaskPanicked Kind = "engine.task_panicked"
)

// Event 一个事件。没用到的字段是零值。
type Event struct {
	Kind Kind
	// Time 事件发生的时刻 (UTC)
	Time time.Time
	// UserID 应用自己的用户编号; 不知道是谁时为空 (上游登录失败等)
	UserID account.UserID
	// Provider 上游名 (上游登录的事件)
	Provider string
	// Reason 原因码。UpstreamFailed: cancelled、state、upstream、unavailable、banned、not_admitted、internal;
	// ConsentDenied: 空或 ReasonAccountDisabled; SessionEnded: 空或 ReasonHookFailed
	Reason string
	// Created 这次登录新建了账号 (UpstreamSignedIn)
	Created bool
	// ClientID 客户端
	ClientID string
	// Resource 资源地址; 空 = 普通登录 (把身份交给客户端)
	Resource string
	// Scope 范围 (空格分隔)
	Scope string
	// Grant 签令牌用的授权方式 (TokenIssued): authorization_code 或 refresh_token
	Grant string

	// 以下是本地账号模块 (localaccount) 的事件用到的字段。

	// Method 用的哪种认证方式: password、upstream、email_code (第二阶段加 totp、recovery_code、passkey)
	Method string
	// Actor 管理面的操作者 (应用自己的用户编号, 经 WithActor 放进 ctx); 空 = 不是管理面的操作或不知道是谁
	Actor account.UserID
	// Attempted 提交上来的登录名: 不可信输入, 截到 64 个字符, 只在登录失败与被限的事件里有
	// (登录名不存在时没有用户编号, 运维要靠它看出在试哪个名字)
	Attempted string
	// Source 请求来源 (应用的 SourceKey 给出的, 通常是解析过的可信地址); 空 = 认不出
	Source string
	// Dimension 被限或计数存储出错的是哪一维: account、source、address、global
	Dimension string
	// Count 附带的数量: 吊销的会话数、口令在泄露库里出现的次数、淘汰的条目数……
	Count int
	// Detail 给人看的补充说明 (存储错误的原文等)。不参与任何程序判断; 不含口令、码、令牌、密钥
	Detail string
}

// ReasonHookFailed SessionEnded 的原因: 应用的登出钩子出错或 panic。
const ReasonHookFailed = "hook_failed"

// ReasonAccountDisabled ConsentDenied 的原因: 账号已不可用 (停用或已不存在)。
const ReasonAccountDisabled = "account_disabled"

// Observer 接收事件。nil = 不通知。
type Observer func(ctx context.Context, e Event)

// Notify 把 e 交给 o (o 为 nil 时什么都不做): 补上 Time, 同步调用; o panic 时拦下并在 logger
// 记一条 (logger 为 nil 时用 slog.Default()), 调用方照常继续。
func Notify(ctx context.Context, logger *slog.Logger, o Observer, e Event) {
	if o == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	defer func() {
		if r := recover(); r != nil {
			if logger == nil {
				logger = slog.Default()
			}
			logger.ErrorContext(ctx, "事件通知的接收方 panic, 已忽略", "event", eventObserverPanicked, "kind", string(e.Kind))
		}
	}()
	o(ctx, e)
}

// eventObserverPanicked 观察者 panic 的留痕事件名。
const eventObserverPanicked = "audit.observer_panicked"
