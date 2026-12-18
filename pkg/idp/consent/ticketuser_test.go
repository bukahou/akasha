package consent

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 用户编号在凭证里的写法: 新写出的是 JSON 字符串; 编号改成字符串之前写出的凭证 (JSON 整数)
// 换版本的那一刻还在有效期内, 照样认, 读出同一个用户。

// legacyConsentTicket / legacyAccountTicket 改动之前两种凭证的内容 (用户编号是整数)。
type legacyConsentTicket struct {
	UserID int64  `json:"u"`
	Next   string `json:"n"`
	CSRF   string `json:"c"`
	Exp    int64  `json:"e"`
}

type legacyAccountTicket struct {
	UserID int64  `json:"u"`
	CSRF   string `json:"c"`
	Exp    int64  `json:"e"`
}

// TestTicket_新写出的用户编号是字符串 不透明的编号原样写进去、原样读回来。
func TestTicket_新写出的用户编号是字符串(t *testing.T) {
	for _, id := range []account.UserID{"42", "u-1", "550e8400-e29b-41d4-a716-446655440000"} {
		raw, err := json.Marshal(consentTicket{UserID: ticketUserID(id), Next: testNext})
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(string(id))
		if !strings.Contains(string(raw), `"u":`+string(want)) {
			t.Errorf("%q 写成了 %s, 期望是 JSON 字符串", id, raw)
		}
		var back consentTicket
		if err := json.Unmarshal(raw, &back); err != nil || account.UserID(back.UserID) != id {
			t.Errorf("%q 读回来是 %q (%v)", id, back.UserID, err)
		}
	}
}

// TestTicket_旧格式的用户编号 整数按十进制读成同一个编号; 别的形状解不出来 (凭证按无效处理)。
func TestTicket_旧格式的用户编号(t *testing.T) {
	for raw, want := range map[string]account.UserID{`{"u":42}`: "42", `{"u":9223372036854775807}`: "9223372036854775807"} {
		var got accountTicket
		if err := json.Unmarshal([]byte(raw), &got); err != nil || account.UserID(got.UserID) != want {
			t.Errorf("%s → %q (%v), 期望 %q", raw, got.UserID, err, want)
		}
	}
	for _, raw := range []string{`{"u":4.2}`, `{"u":1e3}`, `{"u":{}}`, `{"u":[1]}`, `{"u":true}`} {
		var got accountTicket
		if err := json.Unmarshal([]byte(raw), &got); err == nil {
			t.Errorf("%s 解出了 %q, 期望解不出来", raw, got.UserID)
		}
	}
}

// TestConsent_旧格式的凭证照样认 改动前写出的同意页凭证: 显示与提交都按同一个用户走完。
func TestConsent_旧格式的凭证照样认(t *testing.T) {
	f := newFixture(t)
	value, err := f.gate.tickets.sealer.seal(legacyConsentTicket{
		UserID: 42, Next: testNext, CSRF: strings.Repeat("a", 64), Exp: time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	id := "0123456789abcdef"
	c := &http.Cookie{Name: consentCookiePrefix + id, Value: value}
	if w := f.show(id, "", c); w.Code != http.StatusOK {
		t.Fatalf("显示: %d %s", w.Code, w.Body.String())
	}
	w := f.submit(url.Values{"ticket": {id}, "csrf": {strings.Repeat("a", 64)}, "decision": {"allow"}}, c)
	if w.Code != http.StatusFound || len(f.op.approved) != 1 {
		t.Fatalf("提交: %d, 签码 %v", w.Code, f.op.approved)
	}
	if want := []account.UserID{"42", "42", "42"}; !slices.Equal(f.op.users, want) {
		t.Errorf("协议核心拿到的用户 = %q, 期望 %q (显示、提交时整理请求、签码)", f.op.users, want)
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", "https://api.example.test/mcp"); len(recs) != 1 {
		t.Errorf("用户 42 的同意记录 %d 条, 期望 1", len(recs))
	}
}

// TestAccountPage_旧格式的凭证照样认 改动前写出的「已授权的应用」页凭证: 列出与撤销都按同一个用户。
func TestAccountPage_旧格式的凭证照样认(t *testing.T) {
	f := newFixture(t)
	f.seed(t)
	value, err := f.h.account.sealer.seal(legacyAccountTicket{
		UserID: 42, CSRF: strings.Repeat("b", 64), Exp: time.Now().Add(time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Cookie{Name: accountCookieName, Value: value}
	w := f.apps("", c)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Example API") || strings.Contains(w.Body.String(), "someone-else") {
		t.Fatalf("列出: %d, 期望列出用户 42 的 (不含用户 7 的)\n%s", w.Code, w.Body.String())
	}
	w = f.revoke(url.Values{"csrf": {strings.Repeat("b", 64)}, "client_id": {"tp"}, "resource": {"https://api.example.test/mcp"}}, c)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("撤销: %d %s", w.Code, w.Body.String())
	}
	if want := []account.UserID{"42", "42"}; !slices.Equal(f.grants.users, want) {
		t.Errorf("作废凭证时的用户 = %q, 期望 %q", f.grants.users, want)
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "42", "tp", "https://api.example.test/mcp"); len(recs) != 0 {
		t.Errorf("撤销后用户 42 还有 %d 条有效同意", len(recs))
	}
	if recs, _ := f.store.ActiveFor(t.Context(), "7", "tp", "https://api.example.test/mcp"); len(recs) != 1 {
		t.Error("撤销波及了别人的同意")
	}
}
