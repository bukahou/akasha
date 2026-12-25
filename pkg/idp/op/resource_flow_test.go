package op

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// 给资源的授权 (RFC 8707): 外部程序带 resource 参数来要只能用在某个应用上的访问令牌。
// 与 flow_test.go 同一套装置 (内存存储、测试签名), 另加资源登记与一个公开客户端。

const (
	// resAPI 资源 A: sector 是 appA (它的登录客户端), 两个范围, 访问令牌 30 分钟
	resAPI = "https://api.example.test/mcp"
	// resBare 资源 B: sector 是 appB, 没登记范围, 时长取默认
	resBare = "https://bare.example.test/mcp"
	// resGone 停车期间会被删掉的资源 (见 swappableResources)
	resGone = "https://gone.example.test/mcp"
)

// mcpClient 公开客户端 (没有 secret, 靠 PKCE), 回调到本机或固定 https 地址。
var mcpClient = flowClient{
	id:        "mcp-client",
	redirects: []string{"https://mcp.example.test/cb", "http://127.0.0.1:0/callback"},
}

const testResourcesYAML = `
resources:
  - resource: ` + resAPI + `
    name: "Example API"
    sector: example-app
    access_token_ttl: 30m
    scopes:
      - name: api.read
      - name: api.write
  - resource: ` + resBare + `
    name: "Bare API"
    sector: other-app
  - resource: ` + resGone + `
    name: "Gone API"
    sector: example-app
`

// swappableResources 可以在测试中途换掉内容的资源登记 (模拟改了登记文件、滚动重启)。
type swappableResources struct{ reg *resource.Registry }

func (s *swappableResources) FindResource(uri string) (*resource.Resource, error) {
	return s.reg.FindResource(uri)
}

type resourceFixture struct {
	*flowFixture
	store     *MemoryRecords
	resources *swappableResources
}

// consentedBefore 用户早已同意过一切的同意记录: 给资源的授权 (申请的不是客户端自己 sector
// 的资源, 要过同意) 在这组测试里直接签码, 测的是签码之后的事。问不问的规则见 consent_flow_test.go。
type consentedBefore struct{}

func (consentedBefore) Granted(context.Context, account.UserID, string, string, string) (bool, error) {
	return true, nil
}

func (consentedBefore) Ask(http.ResponseWriter, *http.Request, string, account.UserID, time.Time) error {
	return errors.New("同意过的授权不该再去同意页")
}

func newResourceFixture(t *testing.T) *resourceFixture {
	t.Helper()
	store := NewMemoryRecords()
	f := newFlowFixtureWith(t, store)
	clients := flowClientRegistry(t)
	res := &swappableResources{reg: loadTestResources(t, testResourcesYAML, clients)}
	svc := f.handler.svc
	f.handler = newTestHandler(t, HandlerDeps{
		Login:   testLoginLinks(),
		Service: svc, Clients: clients, Resources: res, Verifier: testVerifier{}, Issuer: testIssuer,
		Consent: consentedBefore{},
	})
	f.mux = http.NewServeMux()
	f.handler.Register(f.mux)
	return &resourceFixture{flowFixture: f, store: store, resources: res}
}

// flowClientRegistry flow_test 的三个 confidential client 加一个公开客户端。
func flowClientRegistry(t *testing.T) *client.Registry {
	t.Helper()
	var entries []client.Client
	for _, c := range []flowClient{appA, appB, appC} {
		hash, err := bcrypt.GenerateFromPassword([]byte(c.secret), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, client.Client{
			ClientID: c.id, ClientType: client.TypeConfidential, SecretHash: string(hash),
			Name: c.id, RedirectURIs: c.redirects, SkipConsent: true,
		})
	}
	entries = append(entries, client.Client{
		ClientID: mcpClient.id, ClientType: client.TypePublic, Name: "MCP Client",
		RedirectURIs: mcpClient.redirects, SkipConsent: true,
	})
	return writeClients(t, entries)
}

func writeClients(t *testing.T, entries []client.Client) *client.Registry {
	t.Helper()
	raw, err := yaml.Marshal(map[string][]client.Client{"clients": entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := client.NewRegistryFromFile(path)
	if err != nil {
		t.Fatalf("加载 clients 文件失败: %v", err)
	}
	return reg
}

func loadTestResources(t *testing.T, body string, clients *client.Registry) *resource.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "resources.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := resource.NewRegistryFromFile(path, resource.LoadOptions{
		IsClient: clients.Has, Languages: []string{"zh-CN", "ja", "en"},
	})
	if err != nil {
		t.Fatalf("加载资源文件失败: %v", err)
	}
	return reg
}

// resourceQuery 公开客户端带资源的授权请求 (不带 openid, 与 MCP 客户端一样)。
func resourceQuery(c flowClient, redirectURI, verifier, res, scope string) url.Values {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.id},
		"redirect_uri":          {redirectURI},
		"state":                 {"state-res"},
		"code_challenge":        {s256(verifier)},
		"code_challenge_method": {"S256"},
		"resource":              {res},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	return q
}

func resourceExchangeForm(c flowClient, code, verifier, redirectURI, res string) url.Values {
	f := exchangeForm(code, verifier, redirectURI)
	f.Set("client_id", c.id) // 公开客户端: 表单里带 client_id, 不带 secret
	if res != "" {
		f.Set("resource", res)
	}
	return f
}

func resourceRefreshForm(c flowClient, refreshToken, res string) url.Values {
	f := refreshForm(refreshToken)
	f.Set("client_id", c.id)
	if res != "" {
		f.Set("resource", res)
	}
	return f
}

// resourceTokens /token 给资源的响应体。
type resourceTokens struct {
	IDToken      string  `json:"id_token"`
	AccessToken  string  `json:"access_token"`
	RefreshToken string  `json:"refresh_token"`
	TokenType    string  `json:"token_type"`
	ExpiresIn    int64   `json:"expires_in"`
	Scope        *string `json:"scope"`
}

func mustResourceTokens(t *testing.T, w *httptest.ResponseRecorder) resourceTokens {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("/token 返回 %d, 期望 200: %s", w.Code, w.Body.String())
	}
	var rt resourceTokens
	if err := json.Unmarshal(w.Body.Bytes(), &rt); err != nil {
		t.Fatal(err)
	}
	if rt.AccessToken == "" || rt.RefreshToken == "" {
		t.Fatalf("响应缺访问令牌或 refresh: %s", w.Body.String())
	}
	return rt
}

// TestResourceFlow_兑换与刷新 ⭐ 给资源的令牌: aud 是资源, sub 按资源的 sector 算,
// 不签 id_token, 不要求 openid / offline_access, 刷新照常。
func TestResourceFlow_兑换与刷新(t *testing.T) {
	f := newResourceFixture(t)
	q := resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, "openid offline_access api.read")
	code := f.login(t, q, f.user.ID)
	w := f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil)
	ts := mustResourceTokens(t, w)

	if ts.IDToken != "" {
		t.Error("给资源的授权签了 id_token")
	}
	if ts.Scope == nil || *ts.Scope != "api.read" {
		t.Errorf("响应的 scope = %v, 期望实际给的 api.read (身份类与 offline_access 忽略)", ts.Scope)
	}
	if ts.ExpiresIn != int64((30 * time.Minute).Seconds()) {
		t.Errorf("expires_in = %d, 期望资源登记的 30 分钟", ts.ExpiresIn)
	}

	// 应用登录拿到的 sub = 资源 sector (appA) 下的 sub
	loginSub := PairwiseSub(appA.id, f.user.InternalID, flowSalt)
	c := verifiedClaims(t, ts.AccessToken)
	want := map[string]any{
		"iss": testIssuer, "aud": resAPI, "sub": loginSub,
		"client_id": mcpClient.id, "azp": mcpClient.id, "scope": "api.read",
	}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("访问令牌的 %s = %v, 期望 %v", k, c[k], v)
		}
	}
	if typ := headerOf(t, ts.AccessToken)["typ"]; typ != "at+jwt" {
		t.Errorf("typ = %v, 期望 at+jwt (RFC 9068)", typ)
	}
	if jti, _ := c["jti"].(string); jti == "" {
		t.Error("缺 jti")
	}
	if exp, _ := c["exp"].(float64); int64(exp)-time.Now().Unix() > int64((30 * time.Minute).Seconds()) {
		t.Errorf("exp 超过了资源登记的时长: %v", exp)
	}
	for _, k := range profileClaims {
		if _, ok := c[k]; ok {
			t.Errorf("访问令牌带了用户资料 %q", k)
		}
	}
	if sub := PairwiseSub(mcpClient.id, f.user.InternalID, flowSalt); c["sub"] == sub {
		t.Error("sub 按拿令牌的客户端算了 —— 应用认不出这是谁")
	}
	// 不登记反查映射: 这种令牌不给 /userinfo 用
	if n := len(f.store.subs); n != 0 {
		t.Errorf("pairwise_subs 里有 %d 条, 期望 0", n)
	}

	// 刷新: 换出的令牌 aud、sub 不变
	next := mustResourceTokens(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resAPI), nil))
	nc := verifiedClaims(t, next.AccessToken)
	if nc["aud"] != resAPI || nc["sub"] != loginSub || nc["scope"] != "api.read" {
		t.Errorf("刷新后的令牌: aud=%v sub=%v scope=%v", nc["aud"], nc["sub"], nc["scope"])
	}
	if next.IDToken != "" {
		t.Error("刷新签了 id_token")
	}
	stored := f.store.refreshes[HashOpaque(next.RefreshToken)]
	if stored == nil || stored.Resource != resAPI || stored.FamilyStartedAt == nil {
		t.Errorf("refresh 没有绑定资源或链起点: %+v", stored)
	}

	// 对照: 同一个人用 appA 登录, id_token 的 sub 与上面相同
	login := f.loginAndExchange(t, appA, f.user.ID)
	if verifiedClaims(t, login.IDToken)["sub"] != loginSub {
		t.Error("登录拿到的 sub 与资源令牌里的不同")
	}
}

// TestResourceFlow_sub固定向量 同一个人: 经登录客户端拿到的 sub 与经资源 (sector = 该登录
// 客户端) 拿到的访问令牌里的 sub 相同, 且都等于写死的值 (与 TestPairwiseSub_FixedVectors 同源)。
func TestResourceFlow_sub固定向量(t *testing.T) {
	const salt = "0000000000000000000000000000000000000000000000000000000000000000"
	const want = "5e0e761387a29a69a3232dad670294eab779ba441306461e34d9b782d00c397b"
	loginClient := flowClient{id: "example-client-a", secret: "example-client-a-secret", redirects: []string{"https://a.example.test/cb"}}

	store := NewMemoryRecords()
	users := newMemUsers()
	user := users.add(account.User{
		InternalID: account.DeriveInternalID("example-provider", "000000000000000000001"),
		Enabled:    true, Name: "Vector",
	})
	hash, err := bcrypt.GenerateFromPassword([]byte(loginClient.secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	clients := writeClients(t, []client.Client{
		{ClientID: loginClient.id, ClientType: client.TypeConfidential, SecretHash: string(hash), Name: "A", RedirectURIs: loginClient.redirects, SkipConsent: true},
		{ClientID: mcpClient.id, ClientType: client.TypePublic, Name: "MCP", RedirectURIs: mcpClient.redirects, SkipConsent: true},
	})
	res := loadTestResources(t, "resources:\n  - resource: "+resAPI+"\n    name: A\n    sector: example-client-a\n", clients)
	svc := NewService(store, store, testSigner{}, users, testIssuer, salt, TTLConfig{
		IDToken: 10 * time.Minute, AccessToken: time.Hour, Refresh: 720 * time.Hour, AuthCode: time.Minute,
		RefreshMaxLifetime: flowRefreshMaxLifetime,
	})
	h := newTestHandler(t, HandlerDeps{Service: svc, Clients: clients, Resources: res, Verifier: testVerifier{}, Issuer: testIssuer,
		Login: testLoginLinks(), Consent: consentedBefore{}})
	mux := http.NewServeMux()
	h.Register(mux)
	f := &flowFixture{mux: mux, handler: h, users: users, user: user}

	login := f.loginAndExchange(t, loginClient, user.ID)
	if got := verifiedClaims(t, login.IDToken)["sub"]; got != want {
		t.Errorf("登录拿到的 sub = %v, 期望 %s", got, want)
	}
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), user.ID)
	ts := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	if got := verifiedClaims(t, ts.AccessToken)["sub"]; got != want {
		t.Errorf("资源令牌里的 sub = %v, 期望 %s", got, want)
	}
}

// TestResourceFlow_兑换时资源必须一致 授权时带了资源, 兑换时没带、换了一个、或反过来,
// 都是 invalid_target; 且不消费授权码 (随后带对参数照常兑换)。
func TestResourceFlow_兑换时资源必须一致(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	for why, res := range map[string]string{
		"兑换时没带资源":     "",
		"换成另一个已登记的资源": resBare,
	} {
		w := f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), res), nil)
		mustTokenError(t, w, http.StatusBadRequest, ErrCodeInvalidTarget, why)
	}
	mustTokenError(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), "https://unknown.example.test/mcp"), nil),
		http.StatusBadRequest, ErrCodeInvalidTarget, "没登记的资源")
	twice := resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI)
	twice.Add("resource", resBare)
	mustTokenError(t, f.token(twice, nil), http.StatusBadRequest, ErrCodeInvalidTarget, "带了两个资源")
	// 对照: 带对资源, 这张授权码仍能兑换 (上面几次没有烧掉它)
	mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))

	// 反过来: 普通登录的授权码不能换成给资源的令牌
	loginCode := f.login(t, authorizeQuery(appA, appA.redirect(), verifierA), f.user.ID)
	form := exchangeForm(loginCode, verifierA, appA.redirect())
	form.Set("resource", resAPI)
	mustTokenError(t, f.token(form, &appA), http.StatusBadRequest, ErrCodeInvalidTarget, "登录的授权码带资源来兑换")
	mustTokenSet(t, f.token(exchangeForm(loginCode, verifierA, appA.redirect()), &appA))
}

// TestResourceFlow_刷新时资源必须一致 刷新时带了别的资源同样拒绝, 不作废 refresh; 没带就是授权时的那一个。
func TestResourceFlow_刷新时资源必须一致(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	ts := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	mustTokenError(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resBare), nil),
		http.StatusBadRequest, ErrCodeInvalidTarget, "换成另一个资源")
	next := mustResourceTokens(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resAPI), nil))
	// 没带: 就是授权时的那一个 (golang.org/x/oauth2 续期不带它)
	unnamed := mustResourceTokens(t, f.token(resourceRefreshForm(mcpClient, next.RefreshToken, ""), nil))
	if claims := verifiedClaims(t, unnamed.AccessToken); claims["aud"] != resAPI {
		t.Errorf("没带资源续期: aud = %v, 期望 %s", claims["aud"], resAPI)
	}

	// 登录的 refresh 带资源来刷新
	login := f.loginAndExchange(t, appA, f.user.ID)
	form := refreshForm(login.RefreshToken)
	form.Set("resource", resAPI)
	mustTokenError(t, f.token(form, &appA), http.StatusBadRequest, ErrCodeInvalidTarget, "登录的 refresh 带资源")
	mustTokenSet(t, f.token(refreshForm(login.RefreshToken), &appA))
}

// TestResourceAuthorize_请求校验 /authorize 上的资源: 没登记、要了两个 → invalid_target 回投;
// 带资源时不要求 openid。
func TestResourceAuthorize_请求校验(t *testing.T) {
	f := newResourceFixture(t)
	redirectedError := func(q url.Values) string {
		t.Helper()
		w := f.authorize(q)
		if w.Code != http.StatusFound {
			t.Fatalf("返回 %d, 期望 302", w.Code)
		}
		loc := locationOf(t, w)
		if got := loc.Scheme + "://" + loc.Host + loc.Path; got != mcpClient.redirect() {
			t.Fatalf("跳到了 %s", got)
		}
		return loc.Query().Get("error")
	}
	unknown := resourceQuery(mcpClient, mcpClient.redirect(), verifierA, "https://unknown.example.test/mcp", "")
	if e := redirectedError(unknown); e != ErrCodeInvalidTarget {
		t.Errorf("没登记的资源: error = %q", e)
	}
	two := resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, "")
	two.Add("resource", resBare)
	if e := redirectedError(two); e != ErrCodeInvalidTarget {
		t.Errorf("两个资源: error = %q", e)
	}
	// 对照: 登记过的资源、不带 openid, 正常去登录
	ok := resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, "api.read")
	if w := f.authorize(ok); w.Code != http.StatusFound || locationOf(t, w).Path != "/login" {
		t.Errorf("合法的资源请求返回 %d → %s", w.Code, w.Header().Get("Location"))
	}
}

// TestResourceFlow_范围 不带 scope 给全部; 资源没登记范围时令牌与响应都不带 scope。
func TestResourceFlow_范围(t *testing.T) {
	f := newResourceFixture(t)
	exchange := func(res, scope string) resourceTokens {
		code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, res, scope), f.user.ID)
		return mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), res), nil))
	}
	all := exchange(resAPI, "")
	if all.Scope == nil || *all.Scope != "api.read api.write" {
		t.Errorf("不带 scope: 响应 scope = %v, 期望全部", all.Scope)
	}
	bare := exchange(resBare, "openid anything")
	if bare.Scope == nil || *bare.Scope != "" {
		t.Errorf("没登记范围的资源: 响应的 scope = %v, 期望写出空串", bare.Scope)
	}
	c := verifiedClaims(t, bare.AccessToken)
	if _, ok := c["scope"]; ok {
		t.Errorf("没登记范围的资源: 令牌带了 scope = %v", c["scope"])
	}
	if c["aud"] != resBare || c["sub"] != PairwiseSub(appB.id, f.user.InternalID, flowSalt) {
		t.Errorf("资源 B 的令牌: aud=%v sub=%v", c["aud"], c["sub"])
	}
	if bare.ExpiresIn != int64(resource.DefaultAccessTokenTTL.Seconds()) {
		t.Errorf("不写时长时 expires_in = %d", bare.ExpiresIn)
	}
}

// TestResourceFlow_登记变了 范围从登记里删掉后, 刷新出的令牌不再带它 (刷新只能缩小授权);
// 资源整个删掉后, 刷新与兑换都是 invalid_target。
func TestResourceFlow_登记变了(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	ts := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	goneCode := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierB, resGone, ""), f.user.ID)

	clients := flowClientRegistry(t)
	f.resources.reg = loadTestResources(t, `
resources:
  - resource: `+resAPI+`
    name: "Example API"
    sector: example-app
    scopes:
      - name: api.read
`, clients)
	next := mustResourceTokens(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resAPI), nil))
	if next.Scope == nil || *next.Scope != "api.read" {
		t.Errorf("删掉 api.write 后刷新: scope = %v, 期望只剩 api.read", next.Scope)
	}
	mustTokenError(t, f.token(resourceExchangeForm(mcpClient, goneCode, verifierB, mcpClient.redirect(), resGone), nil),
		http.StatusBadRequest, ErrCodeInvalidTarget, "资源已删掉后兑换")
}

// TestUserinfo_不认资源令牌 给资源的令牌 aud 不是 issuer, /userinfo 拒绝。
func TestUserinfo_不认资源令牌(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	ts := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	call := func(token string) int {
		r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		f.mux.ServeHTTP(w, r)
		return w.Code
	}
	if code := call(ts.AccessToken); code != http.StatusUnauthorized {
		t.Errorf("资源令牌调 /userinfo 返回 %d, 期望 401", code)
	}
	// 对照: 登录的 access_token 照常
	if code := call(f.loginAndExchange(t, appA, f.user.ID).AccessToken); code != http.StatusOK {
		t.Errorf("登录的 access_token 调 /userinfo 返回 %d", code)
	}
}

// TestResourceFlow_refresh总寿命 给资源的 refresh 链同样受总寿命约束 (与登录的同一个配置)。
func TestResourceFlow_refresh总寿命(t *testing.T) {
	f := newResourceFixture(t)
	code := f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierA, resAPI, ""), f.user.ID)
	ts := mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierA, mcpClient.redirect(), resAPI), nil))
	old := time.Now().Add(-flowRefreshMaxLifetime - time.Minute)
	f.store.refreshes[HashOpaque(ts.RefreshToken)].FamilyStartedAt = &old
	mustInvalidGrant(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resAPI), nil), "超过总寿命的资源 refresh")
	// 对照: 差一小时到期的照常刷新
	code = f.login(t, resourceQuery(mcpClient, mcpClient.redirect(), verifierB, resAPI, ""), f.user.ID)
	ts = mustResourceTokens(t, f.token(resourceExchangeForm(mcpClient, code, verifierB, mcpClient.redirect(), resAPI), nil))
	recent := time.Now().Add(-flowRefreshMaxLifetime + time.Hour)
	f.store.refreshes[HashOpaque(ts.RefreshToken)].FamilyStartedAt = &recent
	mustResourceTokens(t, f.token(resourceRefreshForm(mcpClient, ts.RefreshToken, resAPI), nil))
}
