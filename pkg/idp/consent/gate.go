package consent

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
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
	tickets *cookieJar // nil = 没有库的同意页 (见 NewRecordGate)
	// validity 见 NewRecordGate; nil = 撤销之前一直算数
	validity Validity
}

// errNoConsentPage 没有库的同意页, 却要把人送去。
var errNoConsentPage = errors.New("这个 Gate 只管同意记录, 没有同意页")

// Validity 给出一个判据: userID 的一条没撤销的同意现在还算不算数 (例如过了一次允许管的期限)。每次查同意时调一次。
type Validity func(ctx context.Context, userID account.UserID) (func(rec Record) bool, error)

// NewRecordGate 只管同意记录, 不带库的同意页 (同意界面由应用画)。不算数的同意当成没有; validity 为 nil = 撤销之前一直算数。
func NewRecordGate(store Store, validity Validity) *Gate {
	return &Gate{store: store, validity: validity}
}

// inForce recs 里现在还算数的那些 (都是 userID 的)。
func (g *Gate) inForce(ctx context.Context, userID account.UserID, recs []Record) ([]Record, error) {
	if g.validity == nil || len(recs) == 0 {
		return recs, nil
	}
	valid, err := g.validity(ctx, userID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(recs), func(rec Record) bool { return !valid(rec) }), nil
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
	if err == nil {
		recs, err = g.inForce(ctx, userID, recs)
	}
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
	if g.tickets == nil {
		return errNoConsentPage
	}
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
	if err := g.insert(ctx, rec, p.ClaimedName); err != nil {
		logger.ErrorContext(ctx, "记录同意失败", "event", eventFailed, "err", err, "client_id", p.ClientID)
		return nil, err
	}
	logger.InfoContext(ctx, "用户同意授权", "event", eventGranted, "consent_id", rec.ID, "client_id", p.ClientID,
		"resource", p.Resource, "scope", p.Scope, "local_redirect", p.LocalRedirect, "subject", p.Subject)
	audit.Notify(ctx, logger, events, audit.Event{Kind: audit.ConsentGranted, UserID: userID, ClientID: p.ClientID,
		Resource: p.Resource, Scope: p.Scope})
	return rec, nil
}

// insert 存得下自称的名字的存储一起存。
func (g *Gate) insert(ctx context.Context, rec *Record, claimedName string) error {
	if named, ok := g.store.(NamedStore); ok {
		return named.InsertNamed(ctx, rec, claimedName)
	}
	return g.store.Insert(ctx, rec)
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
