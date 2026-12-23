package idp_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// subFor userID 在登录客户端那里的 sub: 应用确认身份 → 授权码 → 换令牌 → id_token 的 sub (只解出来比较, 验签由别的用例管)。
func (h *embeddedHost) subFor(t *testing.T, userID account.UserID) string {
	t.Helper()
	c := h.target.Login
	verifier := rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {c.RedirectURI}, "scope": {"openid"},
		"state": {"st-sub"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	resp, err := h.client(t).Get(h.issuer + embedMount + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	res, err := h.engine.ContinueAuthorize(t.Context(), location(t, resp).Query().Get("next"), idp.Authenticated{UserID: userID, At: time.Now()})
	if err != nil || res.RedirectURL == "" {
		t.Fatalf("续跑: %+v %v", res, err)
	}
	code := mustURL(t, res.RedirectURL).Query().Get("code")
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {c.RedirectURI},
		"code_verifier": {verifier}, "client_id": {c.ID}, "client_secret": {c.Secret}}
	tok, err := http.PostForm(h.issuer+embedMount+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Body.Close()
	var body struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(tok.Body).Decode(&body); err != nil || body.IDToken == "" {
		t.Fatalf("换令牌: %d %v", tok.StatusCode, err)
	}
	parts := strings.Split(body.IDToken, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Sub == "" {
		t.Fatalf("id_token 的 sub: %v", err)
	}
	return claims.Sub
}

func TestEmbedded_解绑与列出(t *testing.T) {
	h := startEmbeddedHost(t)
	ctx := t.Context()
	carol := testUser("carol")
	bc := newJarBrowser(t)
	h.signInAs(t, bc, carol)
	carolID := h.ownerOf(t, carol.Key)
	extra := testUser("carol-extra")
	h.finishUpstream(t, bc, h.startIntent(t, bc, "/app/link"), extra, nil)
	now := idp.Authenticated{UserID: carolID, At: time.Now()}

	ids, err := h.engine.LinkedUpstreams(ctx, carolID)
	if err != nil || len(ids) != 2 {
		t.Fatalf("列出: %+v %v, 期望两个上游身份", ids, err)
	}

	t.Run("解绑: 去掉一个; 没绑的 (含传了上游名) 回 ErrUpstreamNotLinked; 最后一种不能去掉", func(t *testing.T) {
		if err := h.engine.UnlinkUpstream(ctx, now, h.identityKey, extra.Key); err != nil {
			t.Fatalf("解绑: %v", err)
		}
		if got := h.ownerOf(t, extra.Key); got != "" {
			t.Errorf("解绑之后还归 %q", got)
		}
		if !h.hasEvent(audit.IdentityUnlinked, carolID) {
			t.Error("没有 identity.unlinked 事件")
		}
		if err := h.engine.UnlinkUpstream(ctx, now, h.identityKey, "never-linked"); !errors.Is(err, idp.ErrUpstreamNotLinked) {
			t.Errorf("本来没绑的: %v, 期望 ErrUpstreamNotLinked", err)
		}
		if err := h.engine.UnlinkUpstream(ctx, now, embedUpstream, carol.Key); !errors.Is(err, idp.ErrUpstreamNotLinked) {
			t.Errorf("传了上游名 (不是身份键): %v, 期望 ErrUpstreamNotLinked", err)
		}
		if got := h.ownerOf(t, carol.Key); got != carolID {
			t.Error("传了上游名, 却动了绑定")
		}
		if err := h.engine.UnlinkUpstream(ctx, now, h.identityKey, carol.Key); !errors.Is(err, idp.ErrLastSignInMethod) {
			t.Errorf("最后一种: %v, 期望 ErrLastSignInMethod", err)
		}
		if got := h.ownerOf(t, carol.Key); got != carolID {
			t.Error("最后一种被去掉了")
		}
		stale := idp.Authenticated{UserID: carolID, At: time.Now().Add(-idp.DefaultReauthWindow - time.Minute)}
		if err := h.engine.UnlinkUpstream(ctx, stale, h.identityKey, carol.Key); !errors.Is(err, idp.ErrReauthenticate) {
			t.Errorf("不够近的认证: %v", err)
		}
	})

	t.Run("解绑之后再用同一个上游登录: 另建账号, sub 与原账号不同", func(t *testing.T) {
		before := h.subFor(t, carolID)
		// 再绑一个, 原来那个上游身份就能去掉
		third := testUser("carol-third")
		h.finishUpstream(t, bc, h.startIntent(t, bc, "/app/link"), third, nil)
		if err := h.engine.UnlinkUpstream(ctx, now, h.identityKey, carol.Key); err != nil {
			t.Fatalf("还有别的上游身份时解绑原来那个: %v", err)
		}
		h.signInAs(t, newJarBrowser(t), carol)
		again := h.ownerOf(t, carol.Key)
		if again == "" || again == carolID {
			t.Fatalf("再登录进了 %q, 期望另建的账号", again)
		}
		if after := h.subFor(t, again); after == before {
			t.Fatal("新账号的 sub 与原账号相同: 下游会把两个人当成一个")
		}
	})
}
