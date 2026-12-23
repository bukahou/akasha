package localaccount

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/verification"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 发信的语义 (设计: 对外不可区分的流程异步发, 失败只发事件, 库不重试):
//
//   - 对外的流程在任何账号查找之前先问 deliveryReady: 没配发信或此刻不可用是全站的状态, 与账号无关,
//     直接说出来不泄露任何东西, 用户也不会白等一封永远不来的信。
//   - 签发码与投递都在请求之外的 goroutine 里做 (ctx 与请求脱钩、带 Policy.SendTimeout 的超时): 同步做的话,
//     「这个地址有账号」的那条路多一次写库与一次投递, 耗时就标出了账号是否存在。
//   - 失败 (含投递方 panic) 只发事件: 发码的是 verification.send_failed, 通知的是 email.notify_failed。
//   - 同时在投递中的有上限 (Policy.SendConcurrency): 满了的那一封不投递、同样只发失败事件 —— 让请求等名额,
//     「这个地址有账号」的那条路就会变慢; 发信方卡住时 goroutine 也不会无限地堆起来。

// catalogFor 发信用的模板: 应用给的, 或库自带的三语默认 (没有部署者信息)。DefaultLocale 必须是模板支持的语言。
func catalogFor(cfg Config) (*messages.Catalog, error) {
	cat := cfg.Templates
	if cat == nil {
		var err error
		if cat, err = messages.DefaultCatalog(messages.CatalogOptions{DefaultLocale: cfg.DefaultLocale}); err != nil {
			return nil, wrapError(CodeMisconfigured, "信件模板", err)
		}
	}
	if cfg.DefaultLocale != "" && !slices.Contains(cat.Locales(), cfg.DefaultLocale) {
		return nil, configErr("DefaultLocale %q 不在模板支持的语言 %v 里", cfg.DefaultLocale, cat.Locales())
	}
	return cat, nil
}

// deliveryReady 要发信的对外流程的第一步 (在任何账号查找之前)。
func (a *Accounts) deliveryReady(ctx context.Context) error {
	if a.cfg.Messages == nil {
		return newError(CodeDeliveryUnavailable, "没有配置发信")
	}
	if av, ok := a.cfg.Messages.(MessageAvailability); ok && !av.MessageAvailable(ctx) {
		return newError(CodeDeliveryUnavailable, "发信此刻不可用")
	}
	return nil
}

// locale 这次请求的信用哪种语言 (渲染时才协商成模板支持的一种)。
func (a *Accounts) locale(ctx context.Context) string {
	if a.cfg.Locale != nil {
		if got := a.cfg.Locale(ctx); got != "" {
			return got
		}
	}
	return a.cfg.DefaultLocale
}

// recipientLocale 管理员发起的信用哪种语言: 请求里给的收件人的语言; 没给用默认的 —— 不用这次请求的, 那是管理员的语言。
func (a *Accounts) recipientLocale(given string) string {
	if given != "" {
		return given
	}
	return a.cfg.DefaultLocale
}

// background 在请求之外做一件投递的事。failure 是失败时要发的事件 (Detail 填上原因)。名额满了就不做。
func (a *Accounts) background(ctx context.Context, failure audit.Event, job func(ctx context.Context) error) {
	select {
	case a.sendSlots <- struct{}{}:
	default:
		failure.Detail = "同时在投递中的已到上限 (Policy.SendConcurrency), 这一封没有投递"
		a.emit(ctx, failure)
		return
	}
	detached := context.WithoutCancel(ctx)
	a.inflight.add()
	go func() {
		defer func() {
			<-a.sendSlots
			a.inflight.done()
		}()
		jobCtx, cancel := context.WithTimeout(detached, a.policy.SendTimeout)
		defer cancel()
		if err := runJob(jobCtx, job); err != nil {
			failure.Detail = err.Error()
			a.emit(detached, failure)
		}
	}()
}

// WaitDeliveries 等请求之外进行中的投递 (验证码、通知) 都做完。重启之前、停止接请求之后调它: 不等的话在途的信就丢了 (库不重发)。
// 一件投递最多做 Policy.SendTimeout; ctx 先结束时返回它的错误。
func (a *Accounts) WaitDeliveries(ctx context.Context) error {
	if left, err := a.inflight.wait(ctx); err != nil {
		return fmt.Errorf("还有 %d 封信没有发完: %w", left, err)
	}
	return nil
}

// inflight 进行中的投递有几件。不用 sync.WaitGroup: 等的时候还可能有新的开始, 而且要能按 ctx 放弃。
type inflight struct {
	mu sync.Mutex
	n  int
	// idle 有人在等时不为 nil; 归零时关上
	idle chan struct{}
}

func (f *inflight) add() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
}

func (f *inflight) done() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n--; f.n == 0 && f.idle != nil {
		close(f.idle)
		f.idle = nil
	}
}

// wait 等到归零; ctx 先结束时返回还剩几件与它的错误。
func (f *inflight) wait(ctx context.Context) (int, error) {
	f.mu.Lock()
	if f.n == 0 {
		f.mu.Unlock()
		return 0, nil
	}
	if f.idle == nil {
		f.idle = make(chan struct{})
	}
	idle := f.idle
	f.mu.Unlock()
	select {
	case <-idle:
		return 0, nil
	case <-ctx.Done():
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.n, ctx.Err()
	}
}

// runJob 跑一件投递的事, 把 panic 变成错误 (投递方是应用的代码: 它 panic 不能带倒整个进程)。
func runJob(ctx context.Context, job func(ctx context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("投递时 panic (%T)", r)
		}
	}()
	return job(ctx)
}

// deliver 渲染并投递一封信 (调用方已确认配了发信)。
func (a *Accounts) deliver(ctx context.Context, m messages.Message) error {
	m.Channel = messages.ChannelEmail
	rendered, err := a.catalog.Render(m)
	if err != nil {
		return fmt.Errorf("渲染信件: %w", err)
	}
	return a.cfg.Messages.SendMessage(ctx, rendered)
}

// codeJob 签发一个码并发出去: 交给 background 的那件事。
type codeJob struct {
	codes   *verification.Codes
	purpose messages.Purpose
	subject string
	payload string
	to      string
	ttl     time.Duration
}

// sendCodeLater 在请求之外签发并投递一个码; 失败发 verification.send_failed。
func (a *Accounts) sendCodeLater(ctx context.Context, userID account.UserID, j codeJob) {
	locale := a.locale(ctx)
	a.background(ctx, audit.Event{Kind: audit.VerificationSendFailed, UserID: userID, Reason: string(j.purpose)}, func(ctx context.Context) error {
		code, err := j.codes.Issue(ctx, string(j.purpose), j.subject, j.payload)
		if err != nil {
			return err
		}
		return a.deliver(ctx, messages.Message{Purpose: j.purpose, To: j.to, Code: code, ValidFor: j.ttl, Locale: locale})
	})
}

// noticeEnabled 策略有没有关掉这种通知 (不可关的在构造时就关不掉)。
func (a *Accounts) noticeEnabled(n messages.Notice) bool {
	return !slices.Contains(a.policy.Notify.Off, n)
}

// notifyAddress 给一个已知的地址 (m.To) 发一封通知 (异步)。没配发信或此刻不可用 → notify.skipped。
func (a *Accounts) notifyAddress(ctx context.Context, userID account.UserID, m messages.Message) {
	if !a.noticeEnabled(m.Notice) {
		return
	}
	if err := a.deliveryReady(ctx); err != nil {
		a.emit(ctx, audit.Event{Kind: audit.NotifySkipped, UserID: userID, Reason: string(m.Notice), Detail: err.Error()})
		return
	}
	a.notifyLater(ctx, userID, m, func(context.Context, account.UserID) (string, error) { return m.To, nil })
}

// notifyLater 在请求之外投递一封通知。调用方已确认发信可用、这种通知没有关。收件地址由 address 在请求之外才取; 没有时发 notify.skipped。
func (a *Accounts) notifyLater(ctx context.Context, userID account.UserID, m messages.Message, address func(ctx context.Context, userID account.UserID) (string, error)) {
	a.background(ctx, audit.Event{Kind: audit.EmailNotifyFailed, UserID: userID, Reason: string(m.Notice)}, func(ctx context.Context) error {
		to, err := address(ctx, userID)
		if err != nil {
			return fmt.Errorf("查不到账号的邮箱: %w", err)
		}
		if to == "" {
			a.emit(ctx, audit.Event{Kind: audit.NotifySkipped, UserID: userID, Reason: string(m.Notice), Detail: detailNoAddress})
			return nil
		}
		m.To = to
		return a.deliver(ctx, m)
	})
}

// detailNoAddress 通知没发的原因 (notify.skipped 的 Detail)。
const detailNoAddress = "账号没有已验证的邮箱"

// notifyUser 给账号已验证的邮箱发一封通知 (异步)。账号没有已验证的邮箱 → notify.skipped (应用可以改用站内消息)。
func (a *Accounts) notifyUser(ctx context.Context, userID account.UserID, n messages.Notice, locale string) {
	if !a.noticeEnabled(n) {
		return
	}
	to, err := a.verifiedEmail(ctx, userID)
	switch {
	case err != nil:
		a.emit(ctx, audit.Event{Kind: audit.NotifySkipped, UserID: userID, Reason: string(n), Detail: "查不到账号的邮箱: " + err.Error()})
	case to == "":
		a.emit(ctx, audit.Event{Kind: audit.NotifySkipped, UserID: userID, Reason: string(n), Detail: detailNoAddress})
	default:
		a.notifyAddress(ctx, userID, messages.Message{Notice: n, To: to, Locale: locale})
	}
}
