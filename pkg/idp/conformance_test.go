package idp_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/conformance/fakeupstream"
	"github.com/bukahou/akasha/pkg/idp/federation"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

const (
	hostScope       = "notes:read"
	hostResourceTTL = 10 * time.Minute
	hostUpstream    = "fake"
	hostMetaPrefix  = "https://client.example.test/oauth/"
)

// TestConformance_内存存储的宿主 HTTP 黑盒套件对着只用本模块装起来的 Engine 跑 (内存存储、假上游): 本模块单独测试时
// 也从外面把协议走一遍, 不必等宿主的测试。
func TestConformance_内存存储的宿主(t *testing.T) {
	conformance.Run(t, startMemoryHost(t).target)
}

type memoryHost struct {
	target   conformance.Target
	upstream *fakeupstream.Server
	accounts *account.MemoryStore
}

func startMemoryHost(t *testing.T) *memoryHost {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	issuer := "http://" + srv.Listener.Addr().String()
	upstream := fakeupstream.New(t)
	docs := clientmetatest.NewServer(t)
	docs.Handle(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id":                  "https://client.example.test" + r.URL.Path,
			"client_name":                "Metadata Client",
			"redirect_uris":              []string{"http://localhost/callback"},
			"grant_types":                []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_method": "none",
		})
	})
	h := &memoryHost{upstream: upstream, accounts: account.NewMemoryStore()}
	h.target = conformance.Target{
		Issuer: issuer,
		HTTP:   &http.Client{Timeout: 30 * time.Second},
		// 密钥含表单编码里有特殊含义的字符: Basic 认证前要编码, 服务端要解码
		Login: conformance.ClientFixture{ID: "app-login", Secret: "login+secret/" + rand.Text() + ":=",
			RedirectURI: "https://login.example.test/cb", PostLogoutRedirectURI: "https://login.example.test/logged-out"},
		OtherLogin: conformance.ClientFixture{ID: "app-other-login", Secret: rand.Text(), RedirectURI: "https://other.example.test/cb"},
		ThirdParty: conformance.ClientFixture{ID: "app-third-party", Secret: rand.Text(), RedirectURI: "https://third.example.test/cb"},
		Public:     conformance.ClientFixture{ID: "app-public", RedirectURI: "http://127.0.0.1:53682/callback"},
		Resource:   conformance.ResourceFixture{URI: "https://app.example.test/mcp", Scope: hostScope, AccessTokenTTL: hostResourceTTL},
		MetadataClient: &conformance.MetadataClientFixture{
			ClientID:          hostMetaPrefix + "listed",
			UntrustedClientID: "https://client.example.test/untrusted/listed",
			RedirectURI:       "http://localhost:53682/callback",
		},
		SignIn: h.signIn, Consent: consentOnPage, RevokeConsent: h.revokeConsent, InternalIDs: h.internalIDs, DisableUser: h.disableUser,
	}
	clients, resources := hostRegistries(t, h.target)
	prefixes, err := clientmeta.ParseTrustedPrefixes([]string{hostMetaPrefix})
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	engine, err := idp.NewEngine(idp.Config{
		Issuer:                   issuer,
		SigningKey:               key,
		Secret:                   rand.Text() + rand.Text(),
		Accounts:                 h.accounts,
		Records:                  store.NewMemory(),
		Clients:                  clients,
		TrustedClientURLPrefixes: prefixes,
		ClientMetadataTransport:  idp.ClientMetadataTransport{Dial: docs.Dial, RootCAs: docs.RootCAs()},
		Resources:                resources,
		Upstreams: []federation.OIDCUpstream{{Name: hostUpstream, IdentityKey: upstream.URL, IssuerURL: upstream.URL,
			ClientID: upstream.ClientID, ClientSecret: upstream.ClientSecret}},
		TTL: op.TTLConfig{IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 24 * time.Hour,
			AuthCode: time.Minute, RefreshMaxLifetime: 48 * time.Hour},
		DefaultLocale: "en",
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("装配失败: %v", err)
	}
	if err := engine.DiscoverUpstream(t.Context(), hostUpstream); err != nil {
		t.Fatalf("取上游的发现文档: %v", err)
	}
	mux := http.NewServeMux()
	engine.Register(mux)
	srv.Config.Handler = mux
	srv.Start()
	t.Cleanup(srv.Close)
	return h
}

// signIn 库的登录页 → 点上游登录 → 假上游 (这一趟登录 user) → 库的联邦回调。
func (h *memoryHost) signIn(t *testing.T, b *conformance.Browser, login *http.Response, user conformance.TestUser) *http.Response {
	t.Helper()
	page := b.Follow(t, login)
	var start string
	for _, el := range startTags(t, page) {
		if el.Name.Local == "a" && strings.Contains(attr(el, "href"), "/federation/"+hostUpstream+"/start") {
			start = attr(el, "href")
		}
	}
	if start == "" {
		t.Fatalf("%s (%d) 上没有上游登录的入口", page.Request.URL, page.StatusCode)
	}
	toUpstream := conformance.MustLocation(t, b.Get(t, resolve(t, page, start)))
	h.upstream.Approve(toUpstream.Query().Get("state"), user)
	return b.Get(t, conformance.MustLocation(t, b.Get(t, toUpstream.String())).String())
}

// htmlForm 页面上一个 POST 表单: 提交到哪、隐藏字段。
type htmlForm struct {
	action string
	fields url.Values
}

func postForms(t *testing.T, page *http.Response) []htmlForm {
	t.Helper()
	var forms []htmlForm
	for _, el := range startTags(t, page) {
		switch {
		case el.Name.Local == "form" && strings.EqualFold(attr(el, "method"), http.MethodPost):
			forms = append(forms, htmlForm{action: attr(el, "action"), fields: url.Values{}})
		case el.Name.Local == "input" && attr(el, "type") == "hidden" && len(forms) > 0:
			forms[len(forms)-1].fields.Set(attr(el, "name"), attr(el, "value"))
		}
	}
	return forms
}

// consentOnPage 在同意页的表单上点允许或拒绝。
func consentOnPage(t *testing.T, b *conformance.Browser, page *http.Response, allow bool) *http.Response {
	t.Helper()
	forms := postForms(t, page)
	if len(forms) != 1 {
		t.Fatalf("%s (%d) 不是同意页", page.Request.URL, page.StatusCode)
	}
	decision := "deny"
	if allow {
		decision = "allow"
	}
	forms[0].fields.Set("decision", decision)
	return b.PostForm(t, resolve(t, page, forms[0].action), forms[0].fields)
}

// revokeConsent 登录进「已授权的应用」页, 撤销 (clientID, resource) 那一行。
func (h *memoryHost) revokeConsent(t *testing.T, b *conformance.Browser, user conformance.TestUser, clientID, resource string) {
	t.Helper()
	resp := h.signIn(t, b, b.Get(t, h.target.Issuer+"/account/authorized-apps"), user)
	for hops := 0; resp.StatusCode != http.StatusOK && hops < 5; hops++ {
		resp = b.Follow(t, resp)
	}
	for _, f := range postForms(t, resp) {
		if f.fields.Get("client_id") == clientID && f.fields.Get("resource") == resource {
			if done := conformance.MustLocation(t, b.PostForm(t, resolve(t, resp, f.action), f.fields)); done.Query().Get("revoked") != "1" {
				t.Fatalf("撤销之后跳到了 %s", done)
			}
			return
		}
	}
	t.Fatalf("%s (%d) 上没有 (%s, %q) 这一行", resp.Request.URL, resp.StatusCode, clientID, resource)
}

func (h *memoryHost) userOf(t *testing.T, user conformance.TestUser) *account.User {
	t.Helper()
	fi, err := h.accounts.GetIdentity(t.Context(), h.upstream.URL, user.Key)
	if err != nil || fi == nil {
		t.Fatalf("查不到测试用户 %s 的账号: %v", user.Key, err)
	}
	u, err := h.accounts.GetUserByID(t.Context(), fi.UserID)
	if err != nil || u == nil {
		t.Fatalf("查不到测试用户 %s 的账号: %v", user.Key, err)
	}
	return u
}

func (h *memoryHost) internalIDs(t *testing.T, user conformance.TestUser) []string {
	u := h.userOf(t, user)
	return []string{string(u.ID), u.InternalID}
}

func (h *memoryHost) disableUser(t *testing.T, user conformance.TestUser) {
	if err := h.accounts.SetEnabled(h.userOf(t, user).ID, false); err != nil {
		t.Fatal(err)
	}
}

// startTags 页面里的全部开始标签 (属性值已解掉实体)。
func startTags(t *testing.T, page *http.Response) []xml.StartElement {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(conformance.Body(t, page)))
	d.Strict, d.AutoClose, d.Entity = false, xml.HTMLAutoClose, xml.HTMLEntity
	var out []xml.StartElement
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("解析 %s 的页面: %v", page.Request.URL, err)
		}
		if el, ok := token.(xml.StartElement); ok {
			out = append(out, el.Copy())
		}
	}
}

func attr(el xml.StartElement, name string) string {
	for _, a := range el.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func resolve(t *testing.T, page *http.Response, ref string) string {
	t.Helper()
	u, err := page.Request.URL.Parse(ref)
	if err != nil {
		t.Fatal(err)
	}
	return u.String()
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hostRegistries(t *testing.T, target conformance.Target) (*client.Registry, *resource.Registry) {
	t.Helper()
	dir := t.TempDir()
	confidential := func(c conformance.ClientFixture, name string, skip bool) string {
		s := fmt.Sprintf("  - client_id: %s\n    client_type: confidential\n    secret_hash: %q\n    name: %s\n    redirect_uris: [%q]\n    skip_consent: %v\n",
			c.ID, client.SHA256SecretHash(c.Secret), name, c.RedirectURI, skip)
		if c.PostLogoutRedirectURI != "" {
			s += fmt.Sprintf("    post_logout_redirect_uris: [%q]\n", c.PostLogoutRedirectURI)
		}
		return s
	}
	yaml := "clients:\n" + confidential(target.Login, "App Login", true) + confidential(target.OtherLogin, "App Other Login", true) +
		confidential(target.ThirdParty, "App Third Party", false) +
		fmt.Sprintf("  - client_id: %s\n    client_type: public\n    name: App Public\n    redirect_uris: [\"http://127.0.0.1/callback\"]\n", target.Public.ID)
	clientsFile := filepath.Join(dir, "clients.yaml")
	writeTestFile(t, clientsFile, yaml)
	clients, err := client.NewRegistryFromFile(clientsFile)
	if err != nil {
		t.Fatalf("客户端名单: %v\n%s", err, yaml)
	}
	resourcesFile := filepath.Join(dir, "resources.yaml")
	writeTestFile(t, resourcesFile, fmt.Sprintf("resources:\n  - resource: %s\n    name: App API\n    sector: %s\n    access_token_ttl: %s\n    scopes:\n      - name: %s\n",
		target.Resource.URI, target.Login.ID, hostResourceTTL, hostScope))
	resources, err := resource.NewRegistryFromFile(resourcesFile, resource.LoadOptions{
		IsClient:  func(id string) bool { _, err := clients.FindByClientID(context.Background(), id); return err == nil },
		Languages: []string{"en"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return clients, resources
}
