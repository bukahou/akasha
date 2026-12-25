package op

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// 应用拿着停车的请求续跑 (ResumeParked): 停车之后请求可能已经失效。
func TestResumeParked_请求失效(t *testing.T) {
	f := newFlowFixture(t)
	parked := func(edit func(q url.Values)) string {
		q := authorizeQuery(appA, appA.redirect(), verifierA)
		edit(q)
		return authorizePath + "?" + q.Encode()
	}

	t.Run("客户端已经不认识: 不能回投, 交回给开发者看的说明", func(t *testing.T) {
		_, err := f.handler.ResumeParked(t.Context(), parked(func(q url.Values) { q.Set("client_id", "gone") }), f.user.ID)
		var pe *ParkedError
		if !errors.As(err, &pe) || pe.Code == "" || pe.ClientMetadata || !strings.Contains(pe.Error(), pe.Code) {
			t.Fatalf("%v, 期望带错误码的 *ParkedError", err)
		}
	})
	t.Run("回调地址可信、别的参数不对: 回投错误", func(t *testing.T) {
		res, err := f.handler.ResumeParked(t.Context(), parked(func(q url.Values) { q.Del("code_challenge") }), f.user.ID)
		if err != nil || res.Consent != nil || !strings.HasPrefix(res.RedirectURL, appA.redirect()) || !strings.Contains(res.RedirectURL, "error=") {
			t.Fatalf("(%+v, %v), 期望带 error 的回调地址", res, err)
		}
	})
}
