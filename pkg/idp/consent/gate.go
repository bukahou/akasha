package consent

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// Gate 给协议核心的两件事: 同意过没有 (Granted)、没有就去问 (Ask)。
//
// 单独成一个类型, 是因为协议核心与同意页互相要用对方: 协议核心先拿到 Gate,
// 同意页 (Handler) 再拿协议核心的能力与同一个 Gate —— 装配时没有环。
type Gate struct {
	store   Store
	tickets *cookieJar
}

// consentCookieInfo 同意页凭证的密钥派生用途。
const consentCookieInfo = "akasha-consent-cookie-v1"

// NewGate pairwiseSalt 派生同意页凭证的加密密钥; cookieSecure 跟着 issuer 是否 https。
func NewGate(store Store, pairwiseSalt string, cookieSecure bool) (*Gate, error) {
	s, err := newSealer(pairwiseSalt, consentCookieInfo)
	if err != nil {
		return nil, err
	}
	return &Gate{
		store:   store,
		tickets: &cookieJar{sealer: s, path: consentPath, ttl: consentTTL, secure: cookieSecure},
	}, nil
}

// Granted 这个人是否已经同意过: 同一客户端、同一资源、仍有效, 且范围包含这次要的。
func (g *Gate) Granted(ctx context.Context, userID account.UserID, clientID, resource, scope string) (bool, error) {
	recs, err := g.store.ActiveFor(ctx, userID, clientID, resource)
	if err != nil {
		return false, err
	}
	for _, rec := range recs {
		if covers(rec.Scope, scope) {
			return true, nil
		}
	}
	return false, nil
}

// Ask 把人送去同意页: 停车的请求、用户编号与登录完成的时刻加密进 cookie, 302 到 /consent?ticket=编号。
// 返回错误时什么都还没写, 调用方自己回错误。
func (g *Gate) Ask(w http.ResponseWriter, r *http.Request, next string, userID account.UserID, signedInAt time.Time) error {
	if err := checkTicketUser(userID); err != nil {
		return err
	}
	id, err := randomHex(ticketIDBytes)
	if err != nil {
		return err
	}
	csrf, err := randomHex(csrfBytes)
	if err != nil {
		return err
	}
	ticket := consentTicket{UserID: ticketUserID(userID), Next: next, CSRF: csrf, Exp: time.Now().Add(consentTTL).Unix(),
		SignedInAt: signedInAt.Unix()}
	if err := g.tickets.set(w, consentCookiePrefix+id, ticket); err != nil {
		return err
	}
	http.Redirect(w, r, consentPath+"?ticket="+id, http.StatusFound)
	return nil
}

// Grant 记下 userID 对 p 的同意 (范围是 p.Scope) 并留痕、发事件。记不下来时留痕后返回错误 ——
// 调用方就不签: 没有记录的授权撤销不了, 也查不到。
func (g *Gate) Grant(ctx context.Context, logger *slog.Logger, events audit.Observer, userID account.UserID, p *Prompt) (*Record, error) {
	rec := &Record{
		UserID: userID, ClientID: p.ClientID, Resource: p.Resource, Scope: p.Scope,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if err := g.store.Insert(ctx, rec); err != nil {
		logger.ErrorContext(ctx, "记录同意失败", "event", eventFailed, "err", err, "client_id", p.ClientID)
		return nil, err
	}
	logger.InfoContext(ctx, "用户同意授权", "event", eventGranted, "consent_id", rec.ID, "client_id", p.ClientID,
		"resource", p.Resource, "scope", p.Scope, "local_redirect", p.LocalRedirect, "subject", p.Subject)
	audit.Notify(ctx, logger, events, audit.Event{Kind: audit.ConsentGranted, UserID: userID, ClientID: p.ClientID,
		Resource: p.Resource, Scope: p.Scope})
	return rec, nil
}

// LogDenied 用户拒绝了 p: 留痕、发事件。
func LogDenied(ctx context.Context, logger *slog.Logger, events audit.Observer, userID account.UserID, p *Prompt) {
	logger.InfoContext(ctx, "用户拒绝授权", "event", eventDenied, "client_id", p.ClientID, "resource", p.Resource,
		"scope", p.Scope, "subject", p.Subject)
	audit.Notify(ctx, logger, events, audit.Event{Kind: audit.ConsentDenied, UserID: userID, ClientID: p.ClientID,
		Resource: p.Resource, Scope: p.Scope})
}

// LogDeniedUserUnavailable 用户在同意界面点了拒绝, 而账号这时已不可用 (回投的说明是账号停用):
// 留痕、发 ConsentDenied 事件, 原因 audit.ReasonAccountDisabled。p 只用客户端、资源与范围。
func LogDeniedUserUnavailable(ctx context.Context, logger *slog.Logger, events audit.Observer, userID account.UserID, p *Prompt) {
	logger.InfoContext(ctx, "用户拒绝授权, 账号已不可用", "event", eventDenied, "reason", audit.ReasonAccountDisabled,
		"client_id", p.ClientID, "resource", p.Resource, "scope", p.Scope)
	audit.Notify(ctx, logger, events, audit.Event{Kind: audit.ConsentDenied, Reason: audit.ReasonAccountDisabled,
		UserID: userID, ClientID: p.ClientID, Resource: p.Resource, Scope: p.Scope})
}
