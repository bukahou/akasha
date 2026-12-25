package federation

import (
	"net/http"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 应用接手上游登录的结果 (HostHooks.AfterUpstreamSignIn): 第一次用这个上游身份登录 Created 为 true、之后为 false,
// 是同一个账号; At 是核完回调的时刻 (UTC); Next 是发起时带的。
func TestHost_登录结果带是否新建与登录时刻(t *testing.T) {
	up := newFakeUpstream(t)
	provider := newTestProvider(t, up, spySafeNext, false)
	if err := provider.Discover(t.Context()); err != nil {
		t.Fatalf("取假上游的发现文档失败: %v", err)
	}
	var got []UpstreamSignIn
	h, err := NewHandler(Deps{
		Registry: NewRegistry(provider), Accounts: account.NewService(account.NewMemoryStore()), OP: OPBridge{SafeNext: spySafeNext},
		Host: &HostHooks{
			AfterUpstreamSignIn: func(_ http.ResponseWriter, _ *http.Request, s UpstreamSignIn) { got = append(got, s) },
			UpstreamFailed: func(_ http.ResponseWriter, _ *http.Request, f UpstreamFailure) {
				t.Errorf("登录没成功: %s", f.Reason)
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	f := &fedFixture{mux: mux, upstream: up, provider: provider}
	var windows [][2]time.Time
	for range 2 {
		before := time.Now()
		f.start(t, fixtureNext)
		f.callback("code=xyz&state=" + f.state)
		windows = append(windows, [2]time.Time{before, time.Now()})
	}
	if len(got) != 2 {
		t.Fatalf("AfterUpstreamSignIn 被调了 %d 次, 期望 2 次", len(got))
	}
	if !got[0].Created || got[1].Created {
		t.Errorf("Created: 第一次 %v、第二次 %v; 期望 true、false", got[0].Created, got[1].Created)
	}
	if got[0].User.ID == "" || got[1].User.ID != got[0].User.ID {
		t.Errorf("两次登录的账号 %q、%q, 期望同一个", got[0].User.ID, got[1].User.ID)
	}
	for i, s := range got {
		if s.At.Before(windows[i][0]) || s.At.After(windows[i][1]) || s.At.Location() != time.UTC {
			t.Errorf("第 %d 次的 At %v 不在 [%v, %v] 之内或不是 UTC", i+1, s.At, windows[i][0], windows[i][1])
		}
		if s.Next != fixtureNext || s.Upstream != "fake" || s.Identity.Subject != "upstream-subject-1" {
			t.Errorf("第 %d 次: Next %q、上游 %q、编号 %q", i+1, s.Next, s.Upstream, s.Identity.Subject)
		}
	}
}
