package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// AKASHA_REFRESH_REUSE_GRACE 接到了 /token 上: 开着时几个请求同时拿同一张 refresh 来续, 拿到的是同一张, 之后都不掉线。
// 用生产的装配与真实数据库 (默认不开时照旧是重放, 由黑盒套件测)。
func TestRefreshReuseGrace_从环境变量到换令牌(t *testing.T) {
	host := startAkasha(t, map[string]string{"AKASHA_REFRESH_REUSE_GRACE": "30s"})
	login := host.target.Login
	user := &account.User{InternalID: account.DeriveInternalID("google", "reuse"), Username: "reuse", Enabled: true}
	if err := storage.NewAccountStore(host.db).CreateUserWithIdentity(t.Context(), user, &account.FederatedIdentity{Provider: "google", Subject: "reuse"}); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	const token = "reuse-grace-first"
	if err := optest.SeedRefresh(t.Context(), storage.NewGrantStore(host.db), &op.RefreshToken{TokenHash: op.HashOpaque(token), FamilyID: op.HashOpaque("family"),
		UserID: user.ID, ClientID: login.ID, Scope: "openid offline_access", ExpiresAt: started.Add(time.Hour), FamilyStartedAt: &started}); err != nil {
		t.Fatal(err)
	}

	refresh := func(token string) (status int, next string, err error) {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {login.ID}, "client_secret": {login.Secret}}
		resp, err := host.target.HTTP.Post(host.target.Issuer+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		err = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body.RefreshToken, err
	}
	current := token
	for round := range 3 {
		var (
			wg     sync.WaitGroup
			status [4]int
			next   [4]string
			errs   [4]error
		)
		for i := range next {
			wg.Go(func() { status[i], next[i], errs[i] = refresh(current) })
		}
		wg.Wait()
		for i := range next {
			if errs[i] != nil || status[i] != http.StatusOK || next[i] == "" || next[i] != next[0] {
				t.Fatalf("第 %d 轮第 %d 个: %d (%v), 与第一个是同一张 = %v", round, i, status[i], errs[i], next[i] == next[0])
			}
		}
		current = next[0]
	}
}
