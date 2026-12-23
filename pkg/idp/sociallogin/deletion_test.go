package sociallogin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// ⭐ 刚登录过的本人注销: 否决 → 停用 → 删用户 → 应用删业务数据, 四步走完; 用户与上游身份都没了; 同一个上游身份再来登录
// 是一个新账号。
func TestDeleteAccount_刚登录过走完四步(t *testing.T) {
	h := newHarness(t)
	user := newUser("delete-")
	who := h.signedIn(t, user)
	log := &hookLog{}
	report, err := h.social.DeleteAccount(t.Context(), who, log.hooks())
	if err != nil {
		t.Fatal(err)
	}
	want := []account.DeletionStep{account.DeletionBefore, account.DeletionDisable, account.DeletionDeleteUser, account.DeletionAfter}
	if report.UserID != who.UserID || !slices.Equal(report.Completed, want) {
		t.Errorf("报告 %+v, 期望四步 %v", report, want)
	}
	if !slices.Equal(log.before, []account.UserID{who.UserID}) || !slices.Equal(log.after, []account.UserID{who.UserID}) {
		t.Errorf("钩子: Before %v、After %v", log.before, log.after)
	}
	if !h.gone(t, who.UserID, user) {
		t.Error("注销之后用户或上游身份关联还在")
	}
	if got := h.deletionEvents(); !slices.Equal(got, []string{string(audit.AccountDeletionStarted), string(audit.AccountDeleted)}) {
		t.Errorf("注销的事件 %v", got)
	}
	again := h.signedIn(t, user)
	if s := h.lastSignIn(t); !s.Created || again.UserID == who.UserID {
		t.Errorf("注销之后再来登录: Created %v、账号 %q (原来 %q); 期望新建一个", s.Created, again.UserID, who.UserID)
	}
}

// 登录太久之前 (或登录时刻是零值、在将来、没给用户编号): 回 ErrReauthenticate, 什么都不动 (钩子不调、账号照常能用、没有事件)。
func TestDeleteAccount_登录太久之前(t *testing.T) {
	h := newHarness(t)
	short := newHarness(t, func(_ *harness, c *Config) { c.Deletion.ReauthWindow = time.Minute })
	user := newUser("stale-")
	who := h.signedIn(t, user)
	shortWho := short.signedIn(t, user)
	cases := map[string]struct {
		h   *harness
		who SignedIn
	}{
		"超出默认的 10 分钟": {h, SignedIn{UserID: who.UserID, At: time.Now().Add(-DefaultReauthWindow - time.Minute)}},
		"超出配的 1 分钟":   {short, SignedIn{UserID: shortWho.UserID, At: time.Now().Add(-2 * time.Minute)}},
		"登录时刻是零值":     {h, SignedIn{UserID: who.UserID}},
		"登录时刻在将来":     {h, SignedIn{UserID: who.UserID, At: time.Now().Add(2 * time.Minute)}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			log := &hookLog{}
			report, err := tc.h.social.DeleteAccount(t.Context(), tc.who, log.hooks())
			if !errors.Is(err, ErrReauthenticate) || report != nil {
				t.Fatalf("得到 (%v, %v), 期望 ErrReauthenticate", report, err)
			}
			if len(log.before)+len(log.after) != 0 {
				t.Error("没过「刚登录过」却调了钩子")
			}
			if u, err := tc.h.accounts.GetUserByID(t.Context(), tc.who.UserID); err != nil || !u.Usable() {
				t.Errorf("没过「刚登录过」, 账号却不能用了: (%v, %v)", u, err)
			}
			if got := tc.h.deletionEvents(); len(got) != 0 {
				t.Errorf("没过「刚登录过」却有注销的事件 %v", got)
			}
		})
	}
	if _, err := h.social.DeleteAccount(t.Context(), SignedIn{At: time.Now()}, account.DeleteHooks{}); !errors.Is(err, errNoUserID) {
		t.Errorf("没有用户编号: %v", err)
	}
}

// 「刚登录过」的边界: 正好在窗口上算刚登录过, 再早一点不算; 时钟差在一分钟之内的将来也算。
func TestSignedInRecently_边界(t *testing.T) {
	h := newHarness(t)
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	h.social.now = func() time.Time { return now }
	for at, ok := range map[time.Time]bool{
		now:                           true,
		now.Add(-DefaultReauthWindow): true,
		now.Add(-DefaultReauthWindow - time.Nanosecond): false,
		now.Add(signInSkew):                             true,
		now.Add(signInSkew + time.Nanosecond):           false,
		{}:                                              false,
	} {
		err := h.social.signedInRecently(at)
		if ok != (err == nil) || (err != nil && !errors.Is(err, ErrReauthenticate)) {
			t.Errorf("At %v: %v, 期望通过 = %v", at, err, ok)
		}
	}
}

// 应用的 Before 否决: 它的错误原样交还, 什么都不动 (账号照常能用、能登录, 不调 After); 只有一个 deletion_failed 事件。
func TestDeleteAccount_Before否决什么都不动(t *testing.T) {
	h := newHarness(t)
	user := newUser("veto-")
	who := h.signedIn(t, user)
	errVeto := errors.New("这是最后一个管理员")
	log := &hookLog{veto: errVeto}
	report, err := h.social.DeleteAccount(t.Context(), who, log.hooks())
	var de *account.DeletionError
	if !errors.Is(err, errVeto) || errors.As(err, &de) {
		t.Fatalf("否决: %v, 期望原样交还应用的错误", err)
	}
	if len(report.Completed) != 0 || len(log.after) != 0 {
		t.Errorf("否决之后做了 %v、调了 After %d 次", report.Completed, len(log.after))
	}
	if u, err := h.accounts.GetUserByID(t.Context(), who.UserID); err != nil || !u.Usable() {
		t.Fatalf("否决之后账号不能用了: (%v, %v)", u, err)
	}
	if got := h.deletionEvents(); !slices.Equal(got, []string{string(audit.AccountDeletionFailed) + "/" + string(account.DeletionBefore)}) {
		t.Errorf("事件 %v", got)
	}
	h.signedIn(t, user)
	if s := h.lastSignIn(t); s.Created || s.User.ID != who.UserID {
		t.Error("否决之后应照常登录进原来的账号")
	}
}

// 每一步失败: 停在那一步 (*account.DeletionError 带步骤, 发 deletion_failed), 前面的已经做了; 再调一次从头走能走完。
// 停用之后失败的账号已经登录不了。
func TestDeleteAccount_每一步失败后重跑都能走完(t *testing.T) {
	for _, step := range []account.DeletionStep{account.DeletionDisable, account.DeletionDeleteUser, account.DeletionAfter} {
		t.Run(string(step), func(t *testing.T) {
			eraser := &flakyEraser{}
			h := newHarness(t, withFlakyEraser(eraser))
			user := newUser("retry-")
			who := h.signedIn(t, user)
			log := &hookLog{}
			if step == account.DeletionAfter {
				log.afterFails = 1
			} else {
				eraser.fail[step] = true
			}
			_, err := h.social.DeleteAccount(t.Context(), who, log.hooks())
			var de *account.DeletionError
			if !errors.As(err, &de) || de.Step != step || !errors.Is(err, errFlaky) {
				t.Fatalf("第一次: %v, 期望停在 %s", err, step)
			}
			u, err := h.accounts.GetUserByID(t.Context(), who.UserID)
			if err != nil {
				t.Fatal(err)
			}
			switch step {
			case account.DeletionDisable:
				if !u.Usable() {
					t.Error("停用失败了, 账号却不能用了")
				}
			case account.DeletionDeleteUser:
				if u == nil || u.Usable() {
					t.Errorf("停用之后删用户失败: 账号应还在且不能用, 得到 %+v", u)
				}
				if resp := h.signIn(t, conformance.NewBrowser(t, nil), user, ""); resp.StatusCode != http.StatusForbidden ||
					h.lastFailure(t).Reason != federation.ReasonBanned {
					t.Errorf("停用之后还能登录: %d", resp.StatusCode)
				}
			case account.DeletionAfter:
				if u != nil {
					t.Error("删业务数据失败之前用户行应已删掉")
				}
			}
			if got := h.deletionEvents(); !slices.Contains(got, string(audit.AccountDeletionFailed)+"/"+string(step)) {
				t.Errorf("事件 %v 里没有停在 %s 的那一个", got, step)
			}
			report, err := h.social.DeleteAccount(t.Context(), who, log.hooks())
			if err != nil {
				t.Fatalf("重跑: %v", err)
			}
			want := []account.DeletionStep{account.DeletionBefore, account.DeletionDisable, account.DeletionDeleteUser, account.DeletionAfter}
			if !slices.Equal(report.Completed, want) {
				t.Errorf("重跑做了 %v, 期望从头走完 %v", report.Completed, want)
			}
			if !h.gone(t, who.UserID, user) {
				t.Error("重跑之后用户或上游身份关联还在")
			}
			if got := h.deletionEvents(); got[len(got)-1] != string(audit.AccountDeleted) {
				t.Errorf("重跑之后最后一个事件 %v", got)
			}
		})
	}
}

// 管理员删人的事件带操作者 (audit.WithActor 放进 ctx 的): 开始、失败、删掉三种都带; 没放时为空 (对照: 本人注销)。
func TestAdminDeleteAccount_事件带操作者(t *testing.T) {
	h := newHarness(t)
	user := newUser("actor-")
	who := h.signedIn(t, user)
	ctx := audit.WithActor(t.Context(), "admin-1")
	failing := account.DeleteHooks{After: func(context.Context, account.UserID) error { return errors.New("业务数据没删掉 (测试注入)") }}
	if _, err := h.social.AdminDeleteAccount(ctx, who.UserID, failing); err == nil {
		t.Fatal("After 失败, 注销却成功了")
	}
	if _, err := h.social.AdminDeleteAccount(ctx, who.UserID, account.DeleteHooks{}); err != nil {
		t.Fatal(err)
	}
	self := h.signedIn(t, newUser("self-"))
	if _, err := h.social.DeleteAccount(t.Context(), self, account.DeleteHooks{}); err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	got := map[audit.Kind]map[account.UserID]int{}
	for _, e := range h.events {
		want := account.UserID("admin-1")
		switch e.Kind {
		case audit.AccountDeletionStarted, audit.AccountDeletionFailed, audit.AccountDeleted:
		default:
			continue
		}
		if e.UserID == self.UserID {
			want = ""
		}
		if e.Actor != want {
			t.Errorf("%s (账号 %q) 的操作者 %q, 期望 %q", e.Kind, e.UserID, e.Actor, want)
		}
		if got[e.Kind] == nil {
			got[e.Kind] = map[account.UserID]int{}
		}
		got[e.Kind][e.UserID]++
	}
	if got[audit.AccountDeletionStarted][who.UserID] != 2 || got[audit.AccountDeletionFailed][who.UserID] != 1 ||
		got[audit.AccountDeleted][who.UserID] != 1 || got[audit.AccountDeleted][self.UserID] != 1 {
		t.Errorf("事件的条数 %v", got)
	}
}

// 管理员删人: 免「刚登录过」, 跑同一个编排 (没给钩子 = 只有停用与删用户); 没开注销 → ErrNotConfigured; 没有用户编号 → 错误。
func TestAdminDeleteAccount(t *testing.T) {
	h := newHarness(t)
	user := newUser("admin-")
	who := h.signedIn(t, user)
	report, err := h.social.AdminDeleteAccount(t.Context(), who.UserID, account.DeleteHooks{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report.Completed, []account.DeletionStep{account.DeletionDisable, account.DeletionDeleteUser}) || !h.gone(t, who.UserID, user) {
		t.Errorf("管理员删人: %v", report.Completed)
	}
	if _, err := h.social.AdminDeleteAccount(t.Context(), "", account.DeleteHooks{}); !errors.Is(err, errNoUserID) {
		t.Errorf("没有用户编号: %v", err)
	}

	off := newHarness(t, func(_ *harness, c *Config) { c.Deletion = DeletionConfig{} })
	offWho := off.signedIn(t, user)
	if _, err := off.social.DeleteAccount(t.Context(), offWho, account.DeleteHooks{}); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("没开注销的自助注销: %v", err)
	}
	if _, err := off.social.AdminDeleteAccount(t.Context(), offWho.UserID, account.DeleteHooks{}); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("没开注销的管理员删人: %v", err)
	}
	if u, err := off.accounts.GetUserByID(t.Context(), offWho.UserID); err != nil || !u.Usable() {
		t.Errorf("没开注销却动了账号: (%v, %v)", u, err)
	}
}
