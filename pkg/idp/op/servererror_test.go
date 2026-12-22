package op

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// askFails 送去同意页时出错的同意 (还没写响应)。
type askFails struct{ *fakeGate }

func (askFails) Ask(http.ResponseWriter, *http.Request, string, account.UserID, time.Time) error {
	return errInjected
}

// 客户端与回调都核对过之后, 这边出了错: 按规范回投 server_error (RFC 6749 §4.1.2.1), 不把人留在登录页。
func TestAuthorize_内部错误回投给客户端(t *testing.T) {
	complete := func(f *flowFixture, q map[string][]string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.handler.CompleteAuthorize(w, httptest.NewRequest(http.MethodGet, "/", nil), "/authorize?"+encode(q), f.user.ID)
		return w
	}
	t.Run("签授权码失败", func(t *testing.T) {
		store := &faultyGrantStore{MemoryRecords: NewMemoryRecords(), failInsertCode: true}
		f := newFlowFixtureWith(t, store)
		w := complete(f, authorizeQuery(appA, appA.redirect(), verifierA))
		q := mustRedirectError(t, w, "/cb", ErrCodeServerError, "state-123")
		if q.Get("error_description") != "internal server error" {
			t.Errorf("原因进了协议字段: %q", q.Get("error_description"))
		}
	})
	t.Run("查同意失败", func(t *testing.T) {
		f := newConsentFixture(t, &fakeGate{err: errInjected})
		mustRedirectError(t, complete(f.flowFixture, authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)), "/cb", ErrCodeServerError, "state-123")
	})
	t.Run("去同意页失败", func(t *testing.T) {
		f := newConsentFixture(t, askFails{&fakeGate{}})
		mustRedirectError(t, complete(f.flowFixture, authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)), "/cb", ErrCodeServerError, "state-123")
	})
	t.Run("要同意却没装配同意页", func(t *testing.T) {
		f := newConsentFixture(t, nil)
		mustRedirectError(t, complete(f.flowFixture, authorizeQuery(thirdParty, thirdParty.redirect(), verifierA)), "/cb", ErrCodeServerError, "state-123")
	})
	t.Run("连断点都读不出: 照旧回登录页", func(t *testing.T) {
		f := newFlowFixture(t)
		w := httptest.NewRecorder()
		f.handler.CompleteAuthorize(w, httptest.NewRequest(http.MethodGet, "/", nil), "/authorize?%zz\x7f", f.user.ID)
		if loc := w.Header().Get("Location"); loc != testLoginLinks().InternalError {
			t.Errorf("去了 %q", loc)
		}
	})
}

func encode(q map[string][]string) string { return url.Values(q).Encode() }
