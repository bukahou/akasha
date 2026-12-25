package mcpaccess_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/clientmeta/clientmetatest"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/resource"
	"github.com/bukahou/akasha/pkg/idp/store"
)

const (
	issuer      = "https://app.example.test"
	serverURL   = "https://app.example.test/mcp"
	programURL  = "https://client.example.test/oauth/web"
	desktopURL  = "https://client.example.test/oauth/desktop"
	webCallback = "https://client.example.test/callback"
	verifier    = "verifier-verifier-verifier-verifier-verifier-1"
)

// accounts 应用的账号: 在里面且为 true 的能用; err 非 nil = 查不出来。
type accounts struct {
	mu     sync.Mutex
	usable map[account.UserID]bool
	err    error
}

func (a *accounts) AccountUsable(_ context.Context, id account.UserID) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.usable[id], a.err
}

func (a *accounts) set(id account.UserID, usable bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.usable[id], a.err = usable, err
}

// lockedBuffer 并发安全的日志缓冲。
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// flakyRecords 可以让每个方法都出错的存储 (只包住核对与停车用到的几个)。
type flakyRecords struct {
	store.MCPRecords
	err error
}

type world struct {
	t       *testing.T
	m       *mcpaccess.MCPAccess
	cfg     mcpaccess.Config
	mux     *http.ServeMux
	docs    *clientmetatest.Server
	acc     *accounts
	records store.MCPRecords
	logs    *lockedBuffer
	mu      sync.Mutex
	events  []audit.Event
}

func documents(w http.ResponseWriter, r *http.Request) {
	id := "https://" + r.Host + r.URL.Path
	doc := map[string]any{"client_id": id, "client_name": "Claude 助手", "grant_types": []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"none"}, "redirect_uris": []string{webCallback}}
	if id == desktopURL {
		doc["redirect_uris"] = []string{"http://localhost/callback"}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

func newWorld(t *testing.T, mutate ...func(*mcpaccess.Config)) *world {
	t.Helper()
	w := &world{t: t, docs: clientmetatest.NewServer(t), acc: &accounts{usable: map[account.UserID]bool{"alice": true, "bob": true}},
		records: store.NewMCPMemory(), logs: &lockedBuffer{}}
	w.docs.Handle(documents)
	trusted, err := clientmeta.ParseTrustedPrefixes([]string{"https://client.example.test/oauth/"})
	if err != nil {
		t.Fatal(err)
	}
	w.cfg = mcpaccess.Config{
		Issuer: issuer, Mount: "/connect", Secret: strings.Repeat("s", 32), TrustedPrograms: trusted,
		Server: mcpaccess.Server{URL: serverURL, Name: "示例应用", InitialScopes: []string{"read"}, Scopes: []resource.Scope{
			{Name: "read", Description: map[string]string{"zh-CN": "读取", "en": "Read"}}, {Name: "write", Description: map[string]string{"zh-CN": "修改"}}}},
		Accounts: w.acc, Records: w.records,
		RequestPage:       func(handle string) string { return "/connect/confirm?request=" + url.QueryEscape(handle) },
		DocumentTransport: mcpaccess.DocumentTransport{Dial: w.docs.Dial, RootCAs: w.docs.RootCAs()},
		Logger:            slog.New(slog.NewTextHandler(w.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Events: func(_ context.Context, e audit.Event) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.events = append(w.events, e)
		},
	}
	for _, f := range mutate {
		f(&w.cfg)
	}
	w.rebuild()
	return w
}

// rebuild 按 cfg 重新装配 (相当于应用重启)。
func (w *world) rebuild() {
	w.t.Helper()
	m, err := mcpaccess.NewMCPAccess(w.cfg)
	if err != nil {
		w.t.Fatal(err)
	}
	w.m, w.mux = m, http.NewServeMux()
	m.Register(w.mux)
}

// sharing 改了配置的另一份装配, 与 w 共用存储与账号。
func (w *world) sharing(mutate func(*mcpaccess.Config)) *world {
	w.t.Helper()
	other := &world{t: w.t, cfg: w.cfg, docs: w.docs, acc: w.acc, records: w.records, logs: w.logs}
	mutate(&other.cfg)
	other.rebuild()
	return other
}

func (w *world) kinds() []audit.Kind {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []audit.Kind
	for _, e := range w.events {
		out = append(out, e.Kind)
	}
	return out
}

func (w *world) do(r *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	w.mux.ServeHTTP(rec, r)
	return rec.Result()
}

// authorizeQuery 一次合规的授权请求; edits 改掉或 (空值) 去掉几项。
func authorizeQuery(program, callback string, edits ...string) url.Values {
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {program}, "redirect_uri": {callback}, "resource": {serverURL}, "state": {"st-1"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	for i := 0; i+1 < len(edits); i += 2 {
		if edits[i+1] == "" {
			q.Del(edits[i])
			continue
		}
		q.Set(edits[i], edits[i+1])
	}
	return q
}

// authorize 发起授权, 返回响应与跳去的地址。
func (w *world) authorize(q url.Values) (*http.Response, *url.URL) {
	w.t.Helper()
	res := w.do(httptest.NewRequest(http.MethodGet, issuer+"/connect/authorize?"+q.Encode(), nil))
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		w.t.Fatal(err)
	}
	return res, loc
}

// parkedHandle 合规的请求: 被送到应用的允许页, 返回句柄。
func (w *world) parkedHandle(q url.Values) string {
	w.t.Helper()
	res, loc := w.authorize(q)
	if res.StatusCode != http.StatusFound || loc.Path != "/connect/confirm" || loc.IsAbs() {
		body, _ := io.ReadAll(res.Body)
		w.t.Fatalf("应送去允许页: %d %s %s", res.StatusCode, loc, body)
	}
	return loc.Query().Get("request")
}

func (w *world) continueAs(handle string, user account.UserID) *mcpaccess.Continuation {
	w.t.Helper()
	c, err := w.m.ContinueRequest(context.Background(), handle, user)
	if err != nil {
		w.t.Fatalf("ContinueRequest: %v", err)
	}
	return c
}

func (w *world) prompt(q url.Values, user account.UserID) *mcpaccess.Prompt {
	w.t.Helper()
	c := w.continueAs(w.parkedHandle(q), user)
	if c.Prompt == nil || c.RedirectURL != "" {
		w.t.Fatalf("应问用户: %+v", c)
	}
	return c.Prompt
}

// redirectOf 只看浏览器该去哪里。
func redirectOf(d *mcpaccess.Decision, err error) (string, error) {
	if d == nil {
		return "", err
	}
	return d.RedirectURL, err
}

// callbackParams 跳转地址是回调地址, 返回带的参数。
func (w *world) callbackParams(target, callback string) url.Values {
	w.t.Helper()
	u, err := url.Parse(target)
	if err != nil || !strings.HasPrefix(target, callback+"?") {
		w.t.Fatalf("应回到 %s: %q (%v)", callback, target, err)
	}
	q := u.Query()
	if q.Get("iss") != issuer || q.Get("state") != "st-1" {
		w.t.Errorf("授权响应要带 iss 与原样的 state: %v", q)
	}
	return q
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	Error        string `json:"error"`
}

func (w *world) post(path string, form url.Values, edit ...func(*http.Request)) (int, tokenResponse) {
	w.t.Helper()
	r := httptest.NewRequest(http.MethodPost, issuer+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, f := range edit {
		f(r)
	}
	res := w.do(r)
	var out tokenResponse
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		w.t.Fatal(err)
	}
	return res.StatusCode, out
}

func codeForm(program, callback, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {program}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {callback}, "resource": {serverURL}}
}

func refreshForm(program, refresh string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {program}, "refresh_token": {refresh}, "resource": {serverURL}}
}

// connect 走完一次连接: 授权 → 允许 → 兑换。
func (w *world) connect(user account.UserID, program, callback string, edits ...string) tokenResponse {
	w.t.Helper()
	p := w.prompt(authorizeQuery(program, callback, edits...), user)
	target, err := redirectOf(w.m.Allow(context.Background(), p.Ticket, user))
	if err != nil {
		w.t.Fatalf("Allow: %v", err)
	}
	status, ts := w.post("/connect/token", codeForm(program, callback, w.callbackParams(target, callback).Get("code")))
	if status != http.StatusOK || ts.AccessToken == "" || ts.RefreshToken == "" || ts.IDToken != "" {
		w.t.Fatalf("兑换: %d %+v", status, ts.Error)
	}
	return ts
}

func (w *world) refresh(program, refresh string) (int, tokenResponse) {
	w.t.Helper()
	return w.post("/connect/token", refreshForm(program, refresh))
}

// mustCaller 这张令牌现在有效, 返回是谁。
func (w *world) mustCaller(token string) *mcpaccess.Caller {
	w.t.Helper()
	c, err := w.m.Authenticate(context.Background(), token)
	if err != nil {
		w.t.Fatalf("令牌应有效: %v", err)
	}
	return c
}

func (w *world) mustReject(token string, want error, why string) {
	w.t.Helper()
	if c, err := w.m.Authenticate(context.Background(), token); !errors.Is(err, want) {
		w.t.Errorf("%s: 得到 %+v (%v), 期望 %v", why, c, err, want)
	}
}
