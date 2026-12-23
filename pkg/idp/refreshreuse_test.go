package idp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// Config.RefreshReuseGrace 接到了 /token 上: 开着时同一张 refresh 重试交回同一张 (换一个实例也一样, 密钥由 Secret 派生),
// 默认不开、照旧是重放。
func TestEngine_续期重用宽限(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(`clients:
  - client_id: spa
    client_type: public
    name: SPA
    redirect_uris: ["https://app.example.test/cb"]
    skip_consent: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	clients, err := client.NewRegistryFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	accounts := account.NewMemoryStore()
	user := &account.User{InternalID: account.DeriveInternalID("p", "s"), Username: "u", Enabled: true}
	if err := accounts.CreateUserWithIdentity(t.Context(), user, &account.FederatedIdentity{Provider: "p", Subject: "s"}); err != nil {
		t.Fatal(err)
	}
	cfg := minimalConfig(t)
	cfg.Clients, cfg.Accounts = clients, accounts

	refresh := func(t *testing.T, grace time.Duration, token string) (int, string) {
		t.Helper()
		cfg.RefreshReuseGrace = grace
		e, err := NewEngine(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		e.Register(mux)
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa"}, "refresh_token": {token}}
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return w.Code, body.RefreshToken
	}
	seed := func(t *testing.T, token string) {
		t.Helper()
		started := time.Now()
		if err := optest.SeedRefresh(t.Context(), cfg.Records, &op.RefreshToken{TokenHash: op.HashOpaque(token), FamilyID: "f-" + token, UserID: user.ID,
			ClientID: "spa", Scope: "openid offline_access", ExpiresAt: started.Add(time.Hour), FamilyStartedAt: &started}); err != nil {
			t.Fatal(err)
		}
	}

	seed(t, "with-grace")
	status, first := refresh(t, 10*time.Second, "with-grace")
	if status != http.StatusOK || first == "" {
		t.Fatalf("续期: %d", status)
	}
	if status, again := refresh(t, 10*time.Second, "with-grace"); status != http.StatusOK || again != first {
		t.Errorf("宽限内重试: %d, 同一张 = %v", status, again == first)
	}
	seed(t, "without-grace")
	if status, _ := refresh(t, 0, "without-grace"); status != http.StatusOK {
		t.Fatalf("续期: %d", status)
	}
	if status, _ := refresh(t, 0, "without-grace"); status != http.StatusBadRequest {
		t.Errorf("没开宽限, 用过的那一张再来: %d, 期望 400", status)
	}
}
