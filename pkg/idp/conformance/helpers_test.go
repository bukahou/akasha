package conformance

import (
	"crypto/rand"
	"crypto/rsa"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// TestTamper 改过的令牌签名一定验不过 (每一张都是), 原样的验得过。
func TestTamper(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyFunc := func(*jwt.Token) (any, error) { return &key.PublicKey, nil }
	for i := range 50 {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"n": i, "r": rand.Text()}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := jwt.Parse(raw, keyFunc); err != nil {
			t.Fatalf("对照: 原样的令牌验不过: %v", err)
		}
		if _, err := jwt.Parse(tamper(raw), keyFunc); err == nil {
			t.Fatalf("第 %d 张: 改过签名的令牌仍然验得过", i)
		}
	}
}

// TestMustNoInternalIDs 内部编号出现在字符串、数值、数组里都认得出; 短编号只比较相等。
func TestMustNoInternalIDs(t *testing.T) {
	ids := []string{"42", "0123456789abcdef"}
	for name, values := range map[string]map[string]any{
		"字符串相等":  {"x": "42"},
		"数值相等":   {"x": float64(42)},
		"长编号被包含": {"x": "prefix-0123456789abcdef-suffix"},
		"数组里的元素": {"x": []any{"a", "0123456789abcdef"}},
	} {
		inner := &recorder{}
		mustNoInternalIDs(inner, name, values, ids)
		if inner.failures == 0 {
			t.Errorf("%s: 没认出内部编号", name)
		}
	}
	clean := &recorder{}
	mustNoInternalIDs(clean, "对照", map[string]any{"a": "x420", "b": float64(1420), "c": "0123456789abcde"}, ids)
	if clean.failures != 0 {
		t.Error("对照: 不含内部编号的值被误报")
	}
}

// recorder 只数断言失败了几次的 reporter。
type recorder struct{ failures int }

func (r *recorder) Helper()               {}
func (r *recorder) Errorf(string, ...any) { r.failures++ }

// TestSameEndpoint 回调地址的比对: 忽略查询串, scheme、主机、端口、路径都要相同。
func TestSameEndpoint(t *testing.T) {
	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	const cb = "http://127.0.0.1:53682/callback"
	if !sameEndpoint(parse(cb+"?code=x&state=y"), cb) {
		t.Error("带查询串的回调没认出")
	}
	for _, other := range []string{"http://127.0.0.1:53683/callback", "https://127.0.0.1:53682/callback",
		"http://127.0.0.1:53682/callback/x", "http://localhost:53682/callback"} {
		if sameEndpoint(parse(other), cb) {
			t.Errorf("%s 被当成了 %s", other, cb)
		}
	}
}
