package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// 按网址认的客户端在托管形里: draft-ietf-oauth-client-id-metadata-document 对授权服务器的三条要求, 固定名单里的客户端都不受影响。

const (
	metaClientURL = "https://client.example.test/oauth/cli"
	metaResource  = "https://client.example.test/oauth/api"
)

// oneListedClient 固定名单里的一个公开客户端。
type oneListedClient struct{}

func (oneListedClient) FindByClientID(_ context.Context, id string) (*client.Client, error) {
	if id != "listed-public" {
		return nil, client.ErrClientNotFound
	}
	return &client.Client{ClientID: id, ClientType: client.TypePublic, Name: "Listed", RedirectURIs: []string{"https://listed.example.test/cb"}}, nil
}

func metadataEngine(t *testing.T, edit ...func(*Config)) (*http.ServeMux, *store.Memory, *clientmetatest.Server) {
	t.Helper()
	docs := clientmetatest.NewServer(t)
	cfg := minimalConfig(t)
	records := store.NewMemory()
	cfg.Records, cfg.Clients = records, oneListedClient{}
	var err error
	if cfg.TrustedClientURLPrefixes, err = clientmeta.ParseTrustedPrefixes([]string{"https://client.example.test/oauth/"}); err != nil {
		t.Fatal(err)
	}
	cfg.ClientMetadataTransport = ClientMetadataTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()}
	if cfg.Resources, _, err = resource.NewSingleRegistry(resource.Resource{URI: metaResource, Name: "API", AccessTokenTTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for _, f := range edit {
		f(&cfg)
	}
	e, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	e.Register(mux)
	return mux, records, docs
}

func serveForm(mux http.Handler, path string, form url.Values, basicUser string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		r.SetBasicAuth(url.QueryEscape(basicUser), "")
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

// 带了客户端认证 (Basic 哪怕密码为空、client_secret、client_assertion) 一律 invalid_client (§5)。
func TestMetadataClient_带了客户端认证要拒绝(t *testing.T) {
	mux, _, _ := metadataEngine(t)
	for name, extra := range map[string]url.Values{
		"client_secret": {"client_secret": {"x"}}, "client_assertion": {"client_assertion": {"x.y.z"}},
		"client_assertion_type": {"client_assertion_type": {"urn:example:jwt"}}, "Basic, 密码为空": nil, "不带": nil,
	} {
		for path, form := range map[string]url.Values{
			"/token": {"grant_type": {"refresh_token"}, "refresh_token": {"never-issued"}}, "/revoke": {"token": {"never-issued"}},
		} {
			for clientID, byURL := range map[string]bool{metaClientURL: true, "listed-public": false} {
				body := url.Values{"client_id": {clientID}}
				for _, more := range []url.Values{form, extra} {
					for k, v := range more {
						body[k] = v
					}
				}
				basic := ""
				if name == "Basic, 密码为空" {
					basic = clientID
				}
				w := serveForm(mux, path, body, basic)
				refused := w.Code == http.StatusUnauthorized && strings.Contains(w.Body.String(), `"invalid_client"`)
				// 固定名单里的公开客户端只有带 client_secret 时拒绝
				if want := name == "client_secret" || byURL && name != "不带"; refused != want {
					t.Errorf("%s %s 带 %s: %d %s", path, clientID, name, w.Code, w.Body)
				}
				if refused && w.Header().Get("WWW-Authenticate") != `Basic realm="akasha"` {
					t.Errorf("WWW-Authenticate = %q", w.Header().Get("WWW-Authenticate"))
				}
			}
		}
	}
}

func authorizeAs(mux http.Handler, clientID string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {"https://client.example.test/cb"}, "resource": {metaResource},
		"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
	}.Encode(), nil))
	return w
}

// 说明文件写的是别的网址: 签给这个客户端的 refresh 与没兑换的授权码立即过期 (§6.1); 别的客户端、别的失败都不作废。
func TestMetadataClient_说明文件写别的网址时作废它的令牌(t *testing.T) {
	mux, records, docs := metadataEngine(t)
	seed := func(token, clientID string) {
		t.Helper()
		now := time.Now()
		if err := optest.SeedRefresh(t.Context(), records, &op.RefreshToken{TokenHash: op.HashOpaque(token), FamilyID: "f-" + token, UserID: "7",
			ClientID: clientID, Resource: metaResource, ExpiresAt: now.Add(time.Hour), FamilyStartedAt: &now}); err != nil {
			t.Fatal(err)
		}
		if err := records.InsertCode(t.Context(), &op.AuthCode{CodeHash: op.HashOpaque("code-" + token), ClientID: clientID, UserID: "7", ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	live := func(token string) (refresh, code bool) {
		t.Helper()
		rt, err := records.FindRefresh(t.Context(), op.HashOpaque(token))
		if err != nil || rt == nil {
			t.Fatal(rt, err)
		}
		ac, err := records.FindCode(t.Context(), op.HashOpaque("code-"+token))
		if err != nil || ac == nil {
			t.Fatal(ac, err)
		}
		return rt.ExpiresAt.After(time.Now()), ac.ExpiresAt.After(time.Now())
	}
	const broken = metaClientURL + "-broken"
	seed("mine", metaClientURL)
	seed("other", metaClientURL+"-other")
	seed("broken", broken)

	docs.ServeJSON(`{"client_id":`, "") // 内容坏了: 说不清是不是换了人
	if w := authorizeAs(mux, broken); w.Code != http.StatusBadRequest {
		t.Fatalf("内容坏了: %d", w.Code)
	}
	docs.ServeJSON(`{"client_id":"https://client.example.test/oauth/else","client_name":"x","redirect_uris":["https://client.example.test/cb"]}`, "")
	if w := authorizeAs(mux, metaClientURL); w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Fatalf("网址对不上: %d %q", w.Code, w.Header().Get("Location"))
	}
	if refresh, code := live("mine"); refresh || code {
		t.Errorf("网址对不上之后仍有效: refresh %v, 授权码 %v", refresh, code)
	}
	for _, token := range []string{"other", "broken"} {
		if refresh, code := live(token); !refresh || !code {
			t.Errorf("%s 被波及: refresh %v, 授权码 %v", token, refresh, code)
		}
	}
}

// 客户端的网址不能就是某个资源的地址 (§10.1): 不认, 也不去取。
func TestMetadataClient_网址不能是资源地址(t *testing.T) {
	mux, _, docs := metadataEngine(t)
	if w := authorizeAs(mux, metaResource); w.Code != http.StatusBadRequest || docs.Hits() != 0 {
		t.Errorf("资源地址当客户端: %d, 取了 %d 次", w.Code, docs.Hits())
	}
	if w := serveForm(mux, "/revoke", url.Values{"client_id": {metaResource}, "token": {"x"}}, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("资源地址当客户端来撤销: %d", w.Code)
	}
	authorizeAs(mux, metaClientURL)
	if docs.Hits() != 1 {
		t.Errorf("对照: 同一个前缀下别的网址应当去取, 取了 %d 次", docs.Hits())
	}
}
