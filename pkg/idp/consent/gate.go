package consent

import (
	"context"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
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

// Ask 把人送去同意页: 停车的请求与用户编号加密进 cookie, 302 到 /consent?ticket=编号。
// 返回错误时什么都还没写, 调用方自己回错误。
func (g *Gate) Ask(w http.ResponseWriter, r *http.Request, next string, userID account.UserID) error {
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
	ticket := consentTicket{UserID: ticketUserID(userID), Next: next, CSRF: csrf, Exp: time.Now().Add(consentTTL).Unix()}
	if err := g.tickets.set(w, consentCookiePrefix+id, ticket); err != nil {
		return err
	}
	http.Redirect(w, r, consentPath+"?ticket="+id, http.StatusFound)
	return nil
}
