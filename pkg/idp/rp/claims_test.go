package rp

import (
	"crypto/sha256"
	"net/http/httptest"
	"net/url"
	"testing"
)

// completeWith 用改过内容的 id_token 走完一次登录。
func completeWith(t *testing.T, fi *fakeIssuer, c *Client) (Result, error) {
	t.Helper()
	q, callback := beginClient(t, c, fi, "/app/home", AuthOptions{})
	return c.Complete(httptest.NewRecorder(), callback(url.Values{"state": {q.Get("state")}, "code": {"c"}}))
}

func TestIdentity_邮箱是否验证过认布尔与字符串(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	for name, tc := range map[string]struct {
		value any
		want  bool
	}{
		"布尔 true": {true, true}, "布尔 false": {false, false}, "字符串 true": {"true", true}, "字符串 false": {"false", false},
		"大写": {"TRUE", false}, "数字": {1, false}, "null": {nil, false}, "对象": {map[string]any{"v": true}, false}, "空串": {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			fi.claims = func(claims map[string]any) {
				claims["email"], claims["name"], claims["email_verified"] = "someone@example.test", "Someone", tc.value
			}
			res, err := completeWith(t, fi, c)
			if err != nil {
				t.Fatalf("登录失败: %v", err)
			}
			if res.Identity.EmailVerified != tc.want || res.Identity.Email != "someone@example.test" {
				t.Errorf("(%q, %v), 期望验证过 = %v", res.Identity.Email, res.Identity.EmailVerified, tc.want)
			}
		})
	}
}

// 展示用的字段类型不对: 当没给, 不让整个登录失败; 别的字段照常。
func TestIdentity_展示字段类型不对当没给(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	fi.claims = func(claims map[string]any) {
		claims["email"], claims["email_verified"] = []string{"someone@example.test"}, true
		claims["name"], claims["preferred_username"], claims["picture"] = map[string]string{"given": "A"}, 42, false
	}
	res, err := completeWith(t, fi, c)
	if err != nil {
		t.Fatalf("登录失败: %v", err)
	}
	if want := (Identity{Subject: "subject-1"}); res.Identity != want {
		t.Errorf("身份 %+v, 期望只有编号 (邮箱当没给, 也就没有「验证过」)", res.Identity)
	}
	fi.claims = func(claims map[string]any) {
		claims["name"], claims["picture"], claims["Email"] = "Someone", 1, "upper-case-claim@example.test"
	}
	if res, err = completeWith(t, fi, c); err != nil || res.Identity != (Identity{Subject: "subject-1", Name: "Someone"}) {
		t.Errorf("(%+v, %v), 期望名字照常、字段名按大小写区分", res.Identity, err)
	}
}

// azp 有就必须是自己; at_hash 有就必须对得上这次的 access token。
func TestIdentity_核对azp与at_hash(t *testing.T) {
	sum := sha256.Sum256([]byte(fakeAccessToken))
	goodHash := b64(sum[:16])
	fi := newFakeIssuer(t)
	c := newNamedClient(t, fi, "one")
	for name, tc := range map[string]struct {
		claims map[string]any
		ok     bool
	}{
		"都没有":           {nil, true},
		"azp 是自己":       {map[string]any{"azp": fakeClientID}, true},
		"azp 是别人":       {map[string]any{"azp": "another-client"}, false},
		"多个受众, azp 是别人": {map[string]any{"aud": []string{fakeClientID, "another-client"}, "azp": "another-client"}, false},
		"多个受众, azp 是自己": {map[string]any{"aud": []string{fakeClientID, "another-client"}, "azp": fakeClientID}, true},
		"azp 不是字符串":     {map[string]any{"azp": []string{fakeClientID}}, false},
		"at_hash 对得上":   {map[string]any{"at_hash": goodHash}, true},
		"at_hash 对不上":   {map[string]any{"at_hash": b64(make([]byte, 16))}, false},
	} {
		t.Run(name, func(t *testing.T) {
			fi.claims = func(claims map[string]any) {
				for k, v := range tc.claims {
					claims[k] = v
				}
			}
			res, err := completeWith(t, fi, c)
			if tc.ok {
				if err != nil || res.Identity.Subject != "subject-1" {
					t.Errorf("(%+v, %v), 期望照常登录", res, err)
				}
				return
			}
			wantReason(t, name, err, ReasonUpstream, "/app/home")
		})
	}
}
