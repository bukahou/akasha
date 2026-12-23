package op

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// 随机串访问令牌: 造出来的样子、和 refresh 一起登记、重用宽限内交回同一张、撤销接口认它。

type onlyEnabled map[account.UserID]bool

func (u onlyEnabled) GetUserByID(_ context.Context, id account.UserID) (*account.User, error) {
	enabled, ok := u[id]
	if !ok {
		return nil, nil
	}
	return &account.User{ID: id, Enabled: enabled}, nil
}

const testResourceURI = "https://app.example.test/mcp"

func testResource() *resource.Resource {
	return &resource.Resource{URI: testResourceURI, Name: "应用", AccessTokenTTL: time.Hour,
		Scopes: []resource.Scope{{Name: "read"}, {Name: "write"}}}
}

// resourceService 只给资源签的 Service 与它的内存存储; grace 是重用宽限 (0 = 不开)。
func resourceService(t *testing.T, grace time.Duration) (*Service, *MemoryRecords) {
	t.Helper()
	reuse, err := NewRefreshReuse(grace, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	records := NewMemoryRecords()
	ttl := TTLConfig{Refresh: 24 * time.Hour, RefreshMaxLifetime: 48 * time.Hour, AuthCode: time.Minute}
	return NewResourceService(records, onlyEnabled{"u1": true}, "https://app.example.test", ttl, WithRefreshReuse(reuse)), records
}

// exchanged 走一遍签码与兑换, 返回令牌。
func exchanged(t *testing.T, s *Service, scope string) *TokenSet {
	t.Helper()
	const verifier = "verifier-verifier-verifier-verifier-verifier-1"
	req := &AuthorizeRequest{ClientID: "c1", RedirectURI: "https://client.example.test/cb", Scope: scope, Resource: testResourceURI,
		CodeChallenge: s256(verifier)}
	code, err := s.IssueCode(context.Background(), req, "u1")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := s.ExchangeCode(context.Background(), "c1", code, verifier, req.RedirectURI, testResource(), nil)
	if err != nil {
		t.Fatalf("兑换: %v", err)
	}
	return ts
}

func TestResourceService_兑换与续期都连同refresh登记访问令牌(t *testing.T) {
	ctx := context.Background()
	s, records := resourceService(t, 0)
	first := exchanged(t, s, "read write")
	if !IsOpaqueToken(first.AccessToken) || first.IDToken != "" || first.ExpiresIn != 3600 {
		t.Fatalf("兑换的响应不对: %d 字符的访问令牌, id_token 有没有 %v, expires_in %d", len(first.AccessToken), first.IDToken != "", first.ExpiresIn)
	}
	got, err := records.FindAccessToken(ctx, HashOpaque(first.AccessToken))
	if err != nil || got == nil || got.Refresh.TokenHash != HashOpaque(first.RefreshToken) || got.Scope != "read write" || got.Refresh.UserID != "u1" {
		t.Fatalf("访问令牌没有连同它那张 refresh 登记: %+v (%v)", got, err)
	}

	second, err := s.RefreshTokens(ctx, "c1", first.RefreshToken, "read", testResource(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = records.FindAccessToken(ctx, HashOpaque(second.AccessToken))
	if got == nil || got.Scope != "read" || got.Refresh.Scope != "read write" {
		t.Fatalf("只要一部分范围时, 访问令牌记这一部分, refresh 仍记全部: %+v", got)
	}
	// 换掉的只是 refresh: 上一张访问令牌还没到期, 照样查得到、没作废
	if old, _ := records.FindAccessToken(ctx, HashOpaque(first.AccessToken)); old == nil || !old.ExpiresAt.After(time.Now()) {
		t.Fatalf("续期不该作废上一张访问令牌: %+v", old)
	}
}

func TestResourceService_重用宽限内交回已登记的那一张(t *testing.T) {
	ctx := context.Background()
	s, records := resourceService(t, 10*time.Second)
	first := exchanged(t, s, "read write")
	second, err := s.RefreshTokens(ctx, "c1", first.RefreshToken, "read", testResource(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// 第二次要的范围不同: 交回的仍是登记着的那一张, 响应里写它真正的范围
	again, err := s.RefreshTokens(ctx, "c1", first.RefreshToken, "", testResource(), nil)
	if err != nil {
		t.Fatalf("宽限内再来: %v", err)
	}
	if again.AccessToken != second.AccessToken || again.RefreshToken != second.RefreshToken || again.Scope != "read" {
		t.Fatalf("宽限内应交回同一组令牌, 范围以登记的为准: 同一张访问令牌 %v, 同一张 refresh %v, 范围 %q",
			again.AccessToken == second.AccessToken, again.RefreshToken == second.RefreshToken, again.Scope)
	}
	if again.ExpiresIn > 3600 || again.ExpiresIn < 3590 {
		t.Errorf("剩余时长应以登记的为准: %d", again.ExpiresIn)
	}
	got, _ := records.FindAccessToken(ctx, HashOpaque(again.AccessToken))
	if got == nil || !got.ExpiresAt.After(time.Now()) {
		t.Fatal("交回的访问令牌没有登记, 用不了")
	}
	if again.AccessToken == again.RefreshToken {
		t.Fatal("访问令牌与 refresh 由同一张算出, 用途没有分开")
	}
}

func TestResourceService_重放与撤销连访问令牌一起作废(t *testing.T) {
	ctx := context.Background()
	alive := func(t *testing.T, records *MemoryRecords, token string) bool {
		t.Helper()
		got, err := records.FindAccessToken(ctx, HashOpaque(token))
		if err != nil || got == nil {
			t.Fatalf("登记不见了: %v", err)
		}
		return got.ExpiresAt.After(time.Now())
	}
	mine := func(rt *RefreshToken) error { return nil }
	for name, end := range map[string]func(s *Service, first, second *TokenSet) error{
		"重放": func(s *Service, first, _ *TokenSet) error {
			if _, err := s.RefreshTokens(ctx, "c1", first.RefreshToken, "", testResource(), nil); !errors.Is(err, ErrRefreshReplayed) {
				return fmt.Errorf("应判成重放, 得到 %v", err)
			}
			return nil
		},
		"撤销接口收到 refresh": func(s *Service, _, second *TokenSet) error {
			_, _, err := s.grants.RevokeRefreshFamily(ctx, second.RefreshToken, mine, time.Now())
			return err
		},
		"撤销接口收到访问令牌": func(s *Service, first, _ *TokenSet) error {
			_, _, err := s.revokeByAccessToken(ctx, first.AccessToken, mine, time.Now())
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, records := resourceService(t, 0)
			first := exchanged(t, s, "read")
			second, err := s.RefreshTokens(ctx, "c1", first.RefreshToken, "", testResource(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !alive(t, records, first.AccessToken) || !alive(t, records, second.AccessToken) {
				t.Fatal("前提不成立: 两张访问令牌这时都应有效")
			}
			if err := end(s, first, second); err != nil {
				t.Fatal(err)
			}
			if alive(t, records, first.AccessToken) || alive(t, records, second.AccessToken) {
				t.Fatalf("访问令牌还有效: 换掉的那一行 %v, 现在这一行 %v", alive(t, records, first.AccessToken), alive(t, records, second.AccessToken))
			}
			if _, err := s.RefreshTokens(ctx, "c1", second.RefreshToken, "", testResource(), nil); err == nil {
				t.Fatal("refresh 还能续")
			}
		})
	}
}

func TestResourceService_不签登录的令牌(t *testing.T) {
	s, _ := resourceService(t, 0)
	_, _, err := s.issueTokens(context.Background(), tokenGrant{UserID: "u1", ClientID: "c1", Scope: "openid"}, "openid", nil, "r", "")
	if !errors.Is(err, errLoginNotOffered) {
		t.Fatalf("没有签名密钥, 不带资源的签发应被拒绝, 得到 %v", err)
	}
}

func TestTokenSet_打印只有占位(t *testing.T) {
	ts := &TokenSet{AccessToken: "secret-access", RefreshToken: "secret-refresh", IDToken: "secret-id"}
	var b strings.Builder
	slog.New(slog.NewJSONHandler(&b, nil)).Info("x", "tokens", ts)
	for _, printed := range []string{fmt.Sprintf("%v %+v %#v %s", ts, ts, ts, ts), b.String()} {
		if strings.Contains(printed, "secret") || !strings.Contains(printed, "redacted") {
			t.Errorf("打印出了令牌: %s", printed)
		}
	}
	// 阳性对照: 写响应用的 JSON 照常有令牌
	if raw, _ := json.Marshal(ts); !strings.Contains(string(raw), "secret-access") {
		t.Errorf("响应体里没有令牌: %s", raw)
	}
}

func TestIsOpaqueToken(t *testing.T) {
	good, err := randomOpaque()
	if err != nil || !IsOpaqueToken(good) {
		t.Fatalf("自己造的认不出: %v", err)
	}
	for _, bad := range []string{"", good[1:], good + "0", strings.ToUpper("ab" + good[2:]), "g" + good[1:]} {
		if bad != good && IsOpaqueToken(bad) {
			t.Errorf("%q 不是这个形状", bad)
		}
	}
}
