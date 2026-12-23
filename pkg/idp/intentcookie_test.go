package idp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 意图 cookie 的签名把目标用户、这次往返的 state、上游名都算进去 (内容里没有它们): 换了其中任何一样都对不上;
// 过期的也不认。
func TestIntentCookie_签名与有效期(t *testing.T) {
	c := newIntentCookies(strings.Repeat("s", 32), []federation.OIDCUpstream{{Name: "up"}}, "/oauth", true)
	state := strings.Repeat("ab", 32)
	rec := httptest.NewRecorder()
	if err := c.set(rec, "up", state, federation.IntentLink, "user-1"); err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, federation.DefaultCookiePrefix+"i_") ||
		cookies[0].Path != "/oauth/federation/" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie: %+v", cookies)
	}
	value := cookies[0].Value
	if strings.Contains(value, "user-1") {
		t.Error("cookie 里有用户编号")
	}
	if kind, err := c.open(value, "user-1", state, "up"); err != nil || kind != federation.IntentLink {
		t.Fatalf("原样核对: (%q, %v)", kind, err)
	}
	for name, try := range map[string]func() error{
		"换了用户": func() error { _, err := c.open(value, "user-2", state, "up"); return err },
		"没有用户": func() error { _, err := c.open(value, "", state, "up"); return err },
		"换了往返": func() error { _, err := c.open(value, "user-1", strings.Repeat("cd", 32), "up"); return err },
		"换了上游": func() error { _, err := c.open(value, "user-1", state, "other"); return err },
		"签名被改": func() error { _, err := c.open(flipSignatureHead(value), "user-1", state, "up"); return err },
		"没有签名": func() error { _, err := c.open(strings.Split(value, ".")[0], "user-1", state, "up"); return err },
		"已经过期": func() error {
			c.now = func() time.Time { return time.Now().Add(federation.DefaultFlowTTL + time.Second) }
			defer func() { c.now = time.Now }()
			_, err := c.open(value, "user-1", state, "up")
			return err
		},
	} {
		if err := try(); !errors.Is(err, errIntentInvalid) {
			t.Errorf("%s: %v, 期望 errIntentInvalid", name, err)
		}
	}
}

// flipSignatureHead 改「内容.签名」里签名段的第一个字符 (仍是合法的 base64url)。不改最后一个字符: 它只有一部分位是数据,
// 改成的字符可能就是原来的, 或只动了多余的位。
func flipSignatureHead(value string) string {
	i := strings.LastIndexByte(value, '.') + 1
	repl := "A"
	if strings.HasPrefix(value[i:], "A") {
		repl = "B"
	}
	return value[:i] + repl + value[i+1:]
}
