package conformance

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// keySet 被测服务公布的公钥集 (发现文档的 jwks_uri)。
type keySet struct {
	suite *suite
	set   jose.JSONWebKeySet
	// raw 公钥集里每把公钥的原始 JSON 字段 (检查有没有私钥成分用)
	raw []map[string]any
}

// refresh 重新取公钥集。
func (k *keySet) refresh(t *testing.T) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, k.suite.endpoints.jwks, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := k.suite.doBack(t, req)
	if r.status != http.StatusOK {
		t.Fatalf("GET %s: %d %s", k.suite.endpoints.jwks, r.status, snippet(r.raw))
	}
	if err := json.Unmarshal([]byte(r.raw), &k.set); err != nil {
		t.Fatalf("公钥集不是合法的 JWKS: %v", err)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(r.raw), &doc); err != nil {
		t.Fatalf("公钥集不是合法的 JSON: %v", err)
	}
	k.raw = doc.Keys
}

// publicKey 按 kid 取公钥; 当前的公钥集里没有时重新取一次 (被测服务可能刚换了密钥)。
func (k *keySet) publicKey(t *testing.T, kid string) (*rsa.PublicKey, error) {
	t.Helper()
	for attempt := 0; attempt < 2; attempt++ {
		if found := k.set.Key(kid); len(found) == 1 {
			pub, ok := found[0].Key.(*rsa.PublicKey)
			if !ok {
				return nil, fmt.Errorf("kid %q 对应的不是 RSA 公钥", kid)
			}
			return pub, nil
		} else if len(found) > 1 {
			return nil, fmt.Errorf("公钥集里有 %d 把公钥的 kid 都是 %q", len(found), kid)
		}
		if attempt == 0 {
			k.refresh(t)
		}
	}
	return nil, fmt.Errorf("公钥集里找不到 kid %q", kid)
}

// verified 一张验过签的 JWT。
type verified struct {
	header map[string]any
	claims jwt.MapClaims
}

// verifyJWT 用公钥集验一张被测服务签的 JWT: 头部有 kid 且在公钥集里、RS256、签名对、
// exp 必填且没过期、iat 不在将来。只验这些; 别的 claim 由调用方核对。
func (s *suite) verifyJWT(t *testing.T, what, raw string) verified {
	t.Helper()
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(raw, claims, func(tok *jwt.Token) (any, error) {
		kid, _ := tok.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("头部没有 kid")
		}
		return s.keys.publicKey(t, kid)
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(5*time.Second),
	)
	if err != nil {
		t.Fatalf("%s 验不过: %v", what, err)
	}
	return verified{header: tok.Header, claims: claims}
}

// tamper 改掉签名段的第一个字符 (仍是合法的 base64url), 签名随之失效。
//
// 不改最后一个字符: 2048 位签名的 base64url 最后一个字符只有一部分位是数据, 改成别的字符
// 可能只动了填充位, 解码出的签名不变。
func tamper(raw string) string {
	i := strings.LastIndexByte(raw, '.') + 1
	if i <= 0 || i >= len(raw) {
		return raw + "x"
	}
	repl := byte('A')
	if raw[i] == 'A' {
		repl = 'B'
	}
	return raw[:i] + string(repl) + raw[i+1:]
}

func (v verified) str(name string) string {
	s, _ := v.claims[name].(string)
	return s
}

// num 数值 claim; 没有或不是数时 ok = false。
func (v verified) num(name string) (int64, bool) {
	f, ok := v.claims[name].(float64)
	if !ok || f != math.Trunc(f) {
		return 0, false
	}
	return int64(f), true
}

// audience aud 的取值 (单个字符串或字符串数组)。
func (v verified) audience() []string {
	switch aud := v.claims["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		out := make([]string, 0, len(aud))
		for _, a := range aud {
			s, _ := a.(string)
			out = append(out, s)
		}
		return out
	}
	return nil
}

// mustAudience aud 正好是 want 这一个。
func mustAudience(t *testing.T, what string, v verified, want string) {
	t.Helper()
	if aud := v.audience(); len(aud) != 1 || aud[0] != want {
		t.Errorf("%s 的 aud = %v, 期望只有 %q", what, v.claims["aud"], want)
	}
}

// mustClaim claim 等于 want。
func mustClaim(t *testing.T, what string, v verified, name string, want any) {
	t.Helper()
	if got := v.claims[name]; got != want {
		t.Errorf("%s 的 %s = %v, 期望 %v", what, name, describe(got), describe(want))
	}
}

// mustNoClaims 这些 claim 一个都没有。
func mustNoClaims(t *testing.T, what string, v verified, names ...string) {
	t.Helper()
	for _, name := range names {
		if got, ok := v.claims[name]; ok {
			t.Errorf("%s 不该带 %s (实际 %v)", what, name, describe(got))
		}
	}
}

// mustOnlyClaims claim 名都在 allowed 里 (令牌里不出现约定之外的东西)。
func mustOnlyClaims(t *testing.T, what string, claims map[string]any, allowed []string) {
	t.Helper()
	for name := range claims {
		if !slices.Contains(allowed, name) {
			t.Errorf("%s 带了约定之外的 %s = %v", what, name, describe(claims[name]))
		}
	}
}

// mustTyp 头部的 typ (媒体类型不分大小写, 可以带 application/ 前缀; RFC 7515 §4.1.9)。
func mustTyp(t *testing.T, what string, v verified, want string) {
	t.Helper()
	typ, _ := v.header["typ"].(string)
	if !strings.EqualFold(typ, want) && !strings.EqualFold(typ, "application/"+want) {
		t.Errorf("%s 的头部 typ = %q, 期望 %s", what, typ, want)
	}
}

// atHash access_token 的 at_hash (OIDC Core §3.1.3.6, RS256: SHA-256 的左半边)。
func atHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

// scopeSet 空格分隔的范围 → 排好序的集合。
func scopeSet(scope string) []string {
	fields := strings.Fields(scope)
	slices.Sort(fields)
	return slices.Compact(fields)
}

// reporter 断言失败时报告的地方 (*testing.T 满足它)。
type reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// mustNoInternalIDs ids 里的值都不出现在 values 里: 字符串 claim 不等于也不包含它 (8 个字符以上时),
// 数值 claim 不等于它。
func mustNoInternalIDs(t reporter, what string, values map[string]any, ids []string) {
	t.Helper()
	for _, id := range ids {
		if id == "" {
			continue
		}
		for name, v := range values {
			switch x := v.(type) {
			case string:
				if x == id || (len(id) >= 8 && strings.Contains(x, id)) {
					t.Errorf("%s 的 %s 含宿主的内部编号", what, name)
				}
			case float64:
				if strconv.FormatFloat(x, 'f', -1, 64) == id {
					t.Errorf("%s 的 %s 等于宿主的内部编号", what, name)
				}
			case []any:
				for i, e := range x {
					mustNoInternalIDs(t, what, map[string]any{fmt.Sprintf("%s[%d]", name, i): e}, []string{id})
				}
			}
		}
	}
}

// 各种令牌里允许出现的 claim (本服务约定的全集; 多出来的就是不该有的)。
var (
	idTokenClaims = []string{
		"iss", "sub", "aud", "exp", "iat", "auth_time", "azp", "at_hash", "nonce", "amr",
		"email", "email_verified", "name", "picture",
	}
	accessTokenClaims = []string{"iss", "sub", "aud", "exp", "iat", "azp", "client_id", "jti", "scope"}
	userinfoFields    = []string{"sub", "email", "email_verified", "name", "picture"}
	// profileClaims 用户资料类 claim: 访问令牌里一个都不该有
	profileClaims = []string{"email", "email_verified", "name", "picture", "preferred_username"}
)
