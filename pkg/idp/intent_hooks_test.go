package idp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// 发起带意图的往返之后、回调之前配置换过 (去掉了这种意图要的钩子): 回调按失败交给应用 (原因 internal), 不调空的钩子;
// 应用连 UpstreamFailed 也没给时显示库的提示页。
func TestHandleIntent_发起之后钩子没了按失败交出(t *testing.T) {
	ctx := t.Context()
	mem := account.NewMemoryStore()
	user, _, err := account.NewService(mem).SignInWithUpstream(ctx, account.UpstreamIdentity{Provider: "up", Subject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	var (
		failures []federation.UpstreamFailure
		pages    []string
	)
	a := &accountSide{
		store: mem, identities: mem, now: time.Now,
		intents: newIntentCookies(strings.Repeat("s", 32), []federation.OIDCUpstream{{Name: "up"}}, "", false),
		signIn: SignIn{
			SessionUser: func(*http.Request) (account.UserID, bool) { return user.ID, true },
			UpstreamFailed: func(_ http.ResponseWriter, _ *http.Request, f federation.UpstreamFailure) {
				failures = append(failures, f)
			},
		},
		failedPage: func(_ http.ResponseWriter, _ *http.Request, reason string) { pages = append(pages, reason) },
	}
	callback := func(kind string) bool {
		state := strings.Repeat("ab", 31) + kind[:2]
		rec := httptest.NewRecorder()
		if err := a.intents.set(rec, "up", state, kind, user.ID); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/federation/up/callback?state="+state, nil)
		for _, c := range rec.Result().Cookies() {
			r.AddCookie(c)
		}
		return a.handleIntent(httptest.NewRecorder(), r, "up", account.UpstreamIdentity{Provider: "up", Subject: "other"}, markIntentNext(kind, "/back"))
	}
	for _, kind := range []string{federation.IntentLink, federation.IntentReauth} {
		if !callback(kind) {
			t.Fatalf("%s: 带意图的往返没有被接手", kind)
		}
		if f := failures[len(failures)-1]; f.Reason != federation.ReasonInternal || f.Intent != kind || f.Next != "/back" {
			t.Errorf("%s: 失败 %+v, 期望 internal / %s / next = /back", kind, f, kind)
		}
	}
	if fi, _ := mem.GetIdentity(ctx, "up", "other"); fi != nil {
		t.Error("钩子没了, 绑定照样写了上游身份")
	}
	a.signIn.UpstreamFailed = nil
	if !callback(federation.IntentLink) || len(pages) != 1 || pages[0] != federation.ReasonInternal {
		t.Errorf("没有 UpstreamFailed 时: 提示页 %v, 期望一次 internal", pages)
	}
}
