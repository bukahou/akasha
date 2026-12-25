package federation

import (
	"context"
	"net/http"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
)

// profileFixture 应用接手登录结果的联邦端点; signIns 收下每次登录的结果。
func profileFixture(t *testing.T) (f *fedFixture, signIns *[]UpstreamSignIn) {
	t.Helper()
	up := newFakeUpstream(t)
	provider := newTestProvider(t, up, spySafeNext, false)
	if err := provider.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	signIns = &[]UpstreamSignIn{}
	h, err := NewHandler(Deps{
		Registry: NewRegistry(provider), Accounts: account.NewService(account.NewMemoryStore()), OP: OPBridge{SafeNext: spySafeNext},
		Host: &HostHooks{
			AfterUpstreamSignIn: func(_ http.ResponseWriter, _ *http.Request, s UpstreamSignIn) { *signIns = append(*signIns, s) },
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
	return &fedFixture{mux: mux, upstream: up, provider: provider}, signIns
}

func (f *fedFixture) signInOnce(t *testing.T, signIns *[]UpstreamSignIn) UpstreamSignIn {
	t.Helper()
	n := len(*signIns)
	f.start(t, fixtureNext)
	f.callback("code=xyz&state=" + f.state)
	if len(*signIns) != n+1 {
		t.Fatal("登录没走完")
	}
	return (*signIns)[n]
}

func (u *fakeUpstream) userinfoCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.userinfoHits
}

// id_token 里资料齐全的上游 (Google 是): 发现文档里有 /userinfo 也不去取, 它坏着也不影响; 资料照常每次刷新, 不算没取全。
func TestProfile_id_token里齐全时不取userinfo(t *testing.T) {
	f, signIns := profileFixture(t)
	f.upstream.set(func(u *fakeUpstream) { u.userinfoDown = true })
	first := f.signInOnce(t, signIns)
	f.upstream.set(func(u *fakeUpstream) {
		u.identity.name, u.identity.email, u.identity.picture = "Renamed", "renamed@example.test", ""
	})
	second := f.signInOnce(t, signIns)
	if n := f.upstream.userinfoCount(); n != 0 {
		t.Errorf("取了 %d 次 /userinfo, 期望不取", n)
	}
	if first.Identity.ProfileIncomplete || second.Identity.ProfileIncomplete {
		t.Error("资料齐全却报成没取全")
	}
	if first.User.Email != "someone@example.test" || first.User.Name != "Fake Upstream User" || first.User.AvatarURL != "https://img.example.test/a.png" {
		t.Errorf("第一次登录存下的资料: %+v", *first.User)
	}
	if u := second.User; u.ID != first.User.ID || u.Email != "renamed@example.test" || u.Name != "Renamed" || u.AvatarURL != "" {
		t.Errorf("上游改了资料之后: %+v, 期望同一个账号、照上游的改 (没有头像就清空)", *u)
	}
}

// 资料只在 /userinfo 里给的上游, 某次没取到: 登录照常, 存着的邮箱、名字、头像不被抹掉; 恢复之后接着刷新。
func TestProfile_userinfo临时失败不抹掉资料(t *testing.T) {
	f, signIns := profileFixture(t)
	f.upstream.set(func(u *fakeUpstream) { u.bareIDToken = true })
	first := f.signInOnce(t, signIns)
	if first.Identity.ProfileIncomplete || first.User.Email != "someone@example.test" || !first.User.EmailVerified {
		t.Fatalf("装置不对: 第一次应从 /userinfo 取到资料: %+v", first.Identity)
	}
	f.upstream.set(func(u *fakeUpstream) { u.userinfoDown = true })
	down := f.signInOnce(t, signIns)
	if !down.Identity.ProfileIncomplete {
		t.Error("没取到却没有报")
	}
	if *down.User != *first.User {
		t.Errorf("没取到之后账号变成 %+v\n期望不变 %+v", *down.User, *first.User)
	}
	f.upstream.set(func(u *fakeUpstream) { u.userinfoDown, u.identity.name = false, "Renamed" })
	if back := f.signInOnce(t, signIns); back.Identity.ProfileIncomplete || back.User.Name != "Renamed" {
		t.Errorf("恢复之后: %+v", back.Identity)
	}
}

// 新来的人赶上没取全资料, 准入因此不放行: 交给应用的原因是 upstream (稍后重试), 不是 not_admitted; 什么都不建。
func TestProfile_新账号没取全时说成上游的问题(t *testing.T) {
	up := newFakeUpstream(t)
	provider := newTestProvider(t, up, spySafeNext, false)
	if err := provider.Discover(t.Context()); err != nil {
		t.Fatal(err)
	}
	up.set(func(u *fakeUpstream) { u.bareIDToken, u.userinfoDown = true, true })
	var failed []UpstreamFailure
	var signedIn int
	var events []audit.Event
	h, err := NewHandler(Deps{
		Registry: NewRegistry(provider), OP: OPBridge{SafeNext: spySafeNext},
		Accounts: account.NewService(account.NewMemoryStore(), account.WithPolicy(account.Policy{
			Admit: func(_ context.Context, id account.UpstreamIdentity) bool { return id.Email != "" }})),
		Host: &HostHooks{
			AfterUpstreamSignIn: func(http.ResponseWriter, *http.Request, UpstreamSignIn) { signedIn++ },
			UpstreamFailed:      func(_ http.ResponseWriter, _ *http.Request, f UpstreamFailure) { failed = append(failed, f) },
		},
		Events: func(_ context.Context, e audit.Event) { events = append(events, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	f := &fedFixture{mux: mux, upstream: up, provider: provider}
	f.start(t, fixtureNext)
	f.callback("code=xyz&state=" + f.state)
	if len(failed) != 1 || failed[0].Reason != ReasonUpstream || failed[0].Next != fixtureNext || signedIn != 0 {
		t.Fatalf("失败 %+v, 登录 %d 次; 期望 upstream、带着 next", failed, signedIn)
	}
	if len(events) != 1 || events[0].Kind != audit.UpstreamFailed || events[0].Reason != ReasonUpstream {
		t.Errorf("事件 %+v", events)
	}
	// 上游恢复之后再来一次: 建号
	up.set(func(u *fakeUpstream) { u.userinfoDown = false })
	f.start(t, fixtureNext)
	f.callback("code=xyz&state=" + f.state)
	if signedIn != 1 || len(failed) != 1 {
		t.Errorf("恢复之后: 登录 %d 次, 失败 %d 次", signedIn, len(failed))
	}
}
