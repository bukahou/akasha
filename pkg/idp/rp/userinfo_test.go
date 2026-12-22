package rp

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// userinfoFixture 发现文档里有 /userinfo 的假上游; body 是它回的内容。
func userinfoFixture(t *testing.T, handler http.HandlerFunc) (*fakeIssuer, *Client, *atomic.Int32, *bytes.Buffer) {
	t.Helper()
	fi := newFakeIssuer(t)
	hits := &atomic.Int32{}
	fi.discovery = func(doc map[string]any) { doc["userinfo_endpoint"] = fi.srv.URL + "/userinfo" }
	fi.userinfo = func(w http.ResponseWriter, r *http.Request) { hits.Add(1); handler(w, r) }
	logs := &bytes.Buffer{}
	c, err := NewClient(t.Context(), Config{
		IssuerURL: fi.srv.URL, ClientID: fakeClientID, ClientSecret: "client-secret-not-real", RedirectURL: "https://rp.example/cb",
		CookieSecret: "cookie-secret-not-a-real-key", Logger: slog.New(slog.NewTextHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return fi, c, hits, logs
}

func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// id_token 里没有邮箱或名字: 去 /userinfo 取, 编号相同才用; id_token 里已经有的不被覆盖。
func TestUserinfo_补上id_token里没有的(t *testing.T) {
	full := `{"sub":"subject-1","email":"info@example.test","email_verified":"true","name":"Info","picture":"https://img.example.test/i.png","preferred_username":"info"}`
	unknown := Identity{Subject: "subject-1", ProfileIncomplete: true} // 没取到: 不说成「上游没有」
	cases := map[string]struct {
		claims map[string]any
		body   string
		want   Identity
		hits   int32
	}{
		"什么都没有": {nil, full, Identity{Subject: "subject-1", Email: "info@example.test", EmailVerified: true, Name: "Info",
			PreferredUsername: "info", Picture: "https://img.example.test/i.png"}, 1},
		"只缺名字: 邮箱与是否验证过都用 id_token 的": {map[string]any{"email": "token@example.test", "email_verified": false}, full,
			Identity{Subject: "subject-1", Email: "token@example.test", Name: "Info", PreferredUsername: "info", Picture: "https://img.example.test/i.png"}, 1},
		"只缺邮箱: 名字与头像用 id_token 的": {map[string]any{"name": "Token", "picture": "https://img.example.test/t.png"}, full,
			Identity{Subject: "subject-1", Email: "info@example.test", EmailVerified: true, Name: "Token", PreferredUsername: "info", Picture: "https://img.example.test/t.png"}, 1},
		"都有: 不去取": {map[string]any{"email": "token@example.test", "name": "Token"}, full,
			Identity{Subject: "subject-1", Email: "token@example.test", Name: "Token"}, 0},
		"编号不同: 不用": {nil, strings.Replace(full, "subject-1", "subject-2", 1), unknown, 1},
		"编号只差大小写":  {nil, strings.Replace(full, "subject-1", "Subject-1", 1), unknown, 1},
		"没有编号":     {nil, `{"email":"info@example.test","name":"Info"}`, unknown, 1},
		"是否验证过是 null, 名字类型不对": {nil, `{"sub":"subject-1","email":"info@example.test","email_verified":null,"name":7}`,
			Identity{Subject: "subject-1", Email: "info@example.test"}, 1},
		"只有编号: 取到了, 上游就是没给": {nil, `{"sub":"subject-1"}`, Identity{Subject: "subject-1"}, 1},
		"不是 JSON": {nil, `<html>`, unknown, 1},
		"太大":      {nil, `{"sub":"subject-1","name":"Info","pad":"` + strings.Repeat("a", 2<<20) + `"}`, unknown, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fi, c, hits, logs := userinfoFixture(t, answer(tc.body))
			fi.claims = func(claims map[string]any) {
				for k, v := range tc.claims {
					claims[k] = v
				}
			}
			res, err := completeWith(t, fi, c)
			if err != nil {
				t.Fatalf("登录失败: %v", err)
			}
			if res.Identity != tc.want || hits.Load() != tc.hits {
				t.Errorf("取了 %d 次, 身份 %+v\n期望 %d 次, %+v", hits.Load(), res.Identity, tc.hits, tc.want)
			}
			if unusable := tc.hits == 1 && tc.want == unknown; unusable != strings.Contains(logs.String(), "level=WARN") {
				t.Errorf("用不了 = %v, 日志:\n%s", unusable, logs)
			}
			if strings.Contains(logs.String(), fakeAccessToken) || strings.Contains(logs.String(), "subject-") {
				t.Errorf("日志里有令牌或编号:\n%s", logs)
			}
		})
	}
}

// 带的是这次的 access token; 上游报错、没有这个端点时登录照常。
func TestUserinfo_取不到不挡住登录(t *testing.T) {
	var auth atomic.Value
	fi, c, hits, _ := userinfoFixture(t, func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	res, err := completeWith(t, fi, c)
	if err != nil || res.Identity != (Identity{Subject: "subject-1", ProfileIncomplete: true}) || hits.Load() != 1 {
		t.Errorf("(%+v, %v), 取了 %d 次", res.Identity, err, hits.Load())
	}
	if auth.Load() != "Bearer "+fakeAccessToken {
		t.Errorf("Authorization = %q", auth.Load())
	}
	plain := newFakeIssuer(t)
	plain.userinfo = func(http.ResponseWriter, *http.Request) { t.Error("发现文档里没有这个端点还去取了") }
	if res, err := completeWith(t, plain, newNamedClient(t, plain, "one")); err != nil || res.Identity != (Identity{Subject: "subject-1"}) {
		t.Errorf("(%+v, %v)", res, err)
	}
}

// 状态码不是 200 的响应不用, 哪怕响应体长得像资料。
func TestUserinfo_状态码不对的响应不用(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusBadGateway} {
		fi, c, hits, _ := userinfoFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"sub":"subject-1","email":"info@example.test","email_verified":true,"name":"Info"}`))
		})
		res, err := completeWith(t, fi, c)
		if err != nil || res.Identity != (Identity{Subject: "subject-1", ProfileIncomplete: true}) || hits.Load() != 1 {
			t.Errorf("%d: (%+v, %v), 取了 %d 次; 期望不用它的内容", status, res.Identity, err, hits.Load())
		}
	}
}

// 卡住的 /userinfo 有自己的时限。
func TestUserinfo_有时限(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	fi, c, _, _ := userinfoFixture(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	c.provider.userinfoTimeout = 50 * time.Millisecond
	start := time.Now()
	res, err := completeWith(t, fi, c)
	if err != nil || res.Identity.Subject != "subject-1" || time.Since(start) > 5*time.Second {
		t.Errorf("(%+v, %v), 用了 %v", res, err, time.Since(start))
	}
}

// 同一个主机上的跳转跟, 跳到别的主机的不跟: 令牌不交给别人, 交回的东西也不用。
func TestUserinfo_不跟跨主机的跳转(t *testing.T) {
	stranger := &atomic.Int32{}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stranger.Add(1)
		answer(`{"sub":"subject-1","email":"other@example.test","name":"Other"}`)(w, r)
	}))
	defer other.Close()
	target := other.URL
	fi, c, hits, _ := userinfoFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("again") {
			answer(`{"sub":"subject-1","email":"info@example.test","name":"Info"}`)(w, r)
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	})
	res, err := completeWith(t, fi, c)
	if err != nil || res.Identity != (Identity{Subject: "subject-1", ProfileIncomplete: true}) || stranger.Load() != 0 {
		t.Errorf("跳到别的主机: (%+v, %v), 那个主机被访问 %d 次", res.Identity, err, stranger.Load())
	}
	target = "/userinfo?again=1"
	if res, err = completeWith(t, fi, c); err != nil || res.Identity.Email != "info@example.test" || hits.Load() != 3 {
		t.Errorf("同一个主机上的跳转: (%+v, %v), 共 %d 次", res.Identity, err, hits.Load())
	}
}
