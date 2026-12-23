package op

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 应用拿着停车的请求续跑 (ResumeParked): 停车之后请求可能已经失效, 登录时刻可能不合要求。
func TestResumeParked_请求失效与登录时刻(t *testing.T) {
	f := newFlowFixture(t)
	now := time.Now()
	parked := func(edit func(q url.Values)) string {
		q := authorizeQuery(appA, appA.redirect(), verifierA)
		edit(q)
		return authorizePath + "?" + q.Encode()
	}
	keep := func(url.Values) {}

	t.Run("客户端已经不认识: 不能回投, 交回给开发者看的说明", func(t *testing.T) {
		_, err := f.handler.ResumeParked(t.Context(), parked(func(q url.Values) { q.Set("client_id", "gone") }), f.user.ID, now, now)
		var pe *ParkedError
		if !errors.As(err, &pe) || pe.Code == "" || pe.ClientMetadata || !strings.Contains(pe.Error(), pe.Code) {
			t.Fatalf("%v, 期望带错误码的 *ParkedError", err)
		}
	})
	t.Run("回调地址可信、别的参数不对: 回投错误", func(t *testing.T) {
		res, err := f.handler.ResumeParked(t.Context(), parked(func(q url.Values) { q.Del("code_challenge") }), f.user.ID, now, now)
		if err != nil || res.Consent != nil || !strings.HasPrefix(res.RedirectURL, appA.redirect()) || !strings.Contains(res.RedirectURL, "error=") {
			t.Fatalf("(%+v, %v), 期望带 error 的回调地址", res, err)
		}
	})
	t.Run("登录早于 max_age 允许的: 要重新确认身份; 停车之后才登录的算满足", func(t *testing.T) {
		next := parked(func(q url.Values) { q.Set("max_age", "60") })
		if _, err := f.handler.ResumeParked(t.Context(), next, f.user.ID, now.Add(-time.Hour), now); !errors.Is(err, ErrReauthenticate) {
			t.Errorf("一小时前登录的: %v, 期望 ErrReauthenticate", err)
		}
		if _, err := f.handler.ResumeParked(t.Context(), next, f.user.ID, now.Add(-time.Hour), now.Add(-2*time.Hour)); err != nil {
			t.Errorf("停车之后才登录的: %v", err)
		}
	})
	t.Run("登录时刻是零值或在将来: 不续跑", func(t *testing.T) {
		for _, at := range []time.Time{{}, now.Add(time.Hour)} {
			if _, err := f.handler.ResumeParked(t.Context(), parked(keep), f.user.ID, at, now); !errors.Is(err, errBadAuthTime) {
				t.Errorf("登录时刻 %v: %v, 期望 errBadAuthTime", at, err)
			}
		}
	})
}
