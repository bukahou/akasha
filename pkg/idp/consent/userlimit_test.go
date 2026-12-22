package consent

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/login"
)

// TestTickets_用户编号的长度上限 编号恰好 MaxUserIDBytes 字节照常发凭证; 多一个字节, 两种页面都
// 不发 cookie: 同意页的 Ask 返回错误 (由协议核心按服务器错误处理), 「已授权的应用」页送去服务器错误页。
func TestTickets_用户编号的长度上限(t *testing.T) {
	f := newFixture(t)
	longest := account.UserID(strings.Repeat("u", account.MaxUserIDBytes))
	tooLong := longest + "u"

	if _, c := f.ask(t, longest); c == nil {
		t.Fatal("最长的编号没发凭证")
	}
	f.signIn(t, longest)

	w := httptest.NewRecorder()
	err := f.gate.Ask(w, httptest.NewRequest(http.MethodGet, "/authorize", nil), "/authorize?client_id=tp", tooLong, testSignedInAt)
	if !errors.Is(err, errTicketUserTooLong) {
		t.Errorf("同意页: 超长的编号得到 %v, 期望 errTicketUserTooLong", err)
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
		t.Errorf("同意页: 出错了还写了 cookie 或跳转: %v %q", w.Result().Cookies(), w.Header().Get("Location"))
	}

	w = httptest.NewRecorder()
	f.h.CompleteSignIn(w, httptest.NewRequest(http.MethodGet, "/federation/x/callback", nil), AccountPageNext, tooLong)
	if w.Code != http.StatusFound || w.Header().Get("Location") != login.PageURL("", login.ReasonInternal) {
		t.Errorf("已授权的应用页: 超长的编号 %d %q, 期望送去服务器错误页", w.Code, w.Header().Get("Location"))
	}
	if len(w.Result().Cookies()) != 0 {
		t.Errorf("已授权的应用页: 出错了还写了 cookie: %v", w.Result().Cookies())
	}
}
