package localaccount_test

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func TestSignIn_口令对一次走完(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	for _, name := range []string{"alice", "alice@example.com"} {
		step, err := h.signIn(name, strongPassword)
		auth := mustDone(t, step, err, id)
		if !slices.Equal(auth.Methods, []localaccount.MethodKind{localaccount.MethodPassword}) || !slices.Equal(auth.AMR, []string{"pwd"}) ||
			auth.Level != localaccount.AssuranceAAL1 || !auth.At.Equal(h.clk.now()) {
			t.Fatalf("%s: 认证结果不对: %+v", name, auth)
		}
	}
	ev, ok := h.ev.find(audit.LoginAllowed)
	// 提交的登录名原文只进失败与被限的事件 (audit.Event.Attempted 的约定)
	if !ok || ev.UserID != id || ev.Attempted != "" || ev.Source != h.source || ev.Method != "password" {
		t.Fatalf("login.allowed 事件不对: %+v", ev)
	}
	_, _ = h.signIn("alice", "wrong password!")
	if ev, ok := h.ev.find(audit.LoginDenied); !ok || ev.Attempted != "alice" {
		t.Fatalf("login.denied 事件应带提交的登录名: %+v", ev)
	}
}

// 凡与凭据相关的失败对外同一个码: 登录名不存在、口令不对、账号没有口令、存的值认不出 (空串、占位串)。
func TestSignIn_凭据相关失败对外同一个码(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "", strongPassword)
	h.dir.add("nopass", "", false, "")
	h.dir.add("placeholder", "", false, "!disabled")
	for _, c := range []struct{ name, password string }{
		{"nobody", strongPassword}, {"alice", "wrong password!"}, {"nopass", strongPassword}, {"placeholder", "!disabled"},
		{"", ""}, {"alice", ""},
	} {
		_, err := h.signIn(c.name, c.password)
		e := wantCode(t, err, localaccount.CodeInvalidCredentials)
		if e.Dimension != "" || e.RetryAfter != 0 || e.Problems != nil {
			t.Errorf("%s: 凭据无效不该带别的字段: %+v", c.name, e)
		}
	}
	ev, ok := h.ev.find(audit.LoginDenied)
	if !ok || ev.Attempted != "nobody" || ev.UserID != "" {
		t.Fatalf("login.denied 事件应带提交的登录名、不存在的人没有用户编号: %+v", ev)
	}
}

// 随迁 (gokit verifier_test): 不存在的用户名不得被任何口令登入 —— 包括空口令、与假哈希同形的串。
func TestSignIn_不存在的用户名不得被任何口令登入(t *testing.T) {
	h := newHarness(t)
	for _, pw := range []string{"", " ", strongPassword, "$argon2id$v=19$m=64,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", strings.Repeat("a", 200)} {
		if _, err := h.signIn("ghost", pw); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Fatalf("口令 %q: 期望 invalid_credentials, 得到 %v", pw, err)
		}
	}
}

// 账号维度退避期间口令对也拒绝: 回「被限」+ 还要等多久 (取整到分钟), 不是「口令不对」。
func TestSignIn_被锁时口令对也拒绝(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "", strongPassword)
	for i := range 10 {
		h.source = "203.0.113." + string(rune('a'+i)) // 换着来源: 只让账号维度到阈值
		if _, err := h.signIn("alice", "wrong password!"); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Fatalf("第 %d 次: %v", i+1, err)
		}
	}
	h.source = "203.0.113.200"
	h.clk.advance(30 * time.Second)
	_, err := h.signIn("alice", strongPassword)
	e := wantCode(t, err, localaccount.CodeThrottled)
	if e.Dimension != localaccount.DimensionAccount || e.RetryAfter != 5*time.Minute {
		t.Fatalf("应是账号维度、还要等 5 分钟 (4 分 30 秒取整): %+v", e)
	}
	if ev, ok := h.ev.find(audit.LoginLocked); !ok || ev.UserID != id || ev.Dimension != "account" {
		t.Fatalf("login.locked 事件不对: %+v", ev)
	}
	// 不存在的登录名同样会被计数、被锁: 「被限」不泄露账号是否存在
	for range 10 {
		_, _ = h.signIn("ghost", "x")
	}
	if _, err := h.signIn("ghost", "x"); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("不存在的登录名也应被限, 得到 %v", err)
	}
	// 衰减到阈值以下之后能登录
	h.clk.advance(5 * time.Minute)
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}

func TestSignIn_口令对放行的开关(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Login.CorrectPasswordBypassesLockout = true })
	id := h.user("alice", "", strongPassword)
	for i := range 10 {
		h.source = "203.0.113." + string(rune('a'+i))
		_, _ = h.signIn("alice", "wrong password!")
	}
	if _, err := h.signIn("alice", "wrong password!"); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("错的口令照样被限: %v", err)
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}

// 来源维度被限时不论口令对错一律拒绝。
func TestSignIn_来源维度被限时连对的也拒绝(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "", strongPassword)
	for i := range h.a.ThrottleRules().SourceThreshold {
		_, _ = h.signIn("name"+strconv.Itoa(i), "x")
	}
	_, err := h.signIn("alice", strongPassword)
	if e := wantCode(t, err, localaccount.CodeThrottled); e.Dimension != localaccount.DimensionSource {
		t.Fatalf("应是来源维度: %+v", e)
	}
	if !h.ev.has(audit.LoginIPBlocked) {
		t.Fatal("应发 login.ip_blocked")
	}
	h.source = "203.0.113.99"
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}

// 来源是空串时跳过来源维度并标出, 不拿空串当键 (否则来源不明的所有人一起被锁)。
func TestSignIn_来源认不出时跳过来源维度(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "", strongPassword)
	h.source = ""
	for i := range 12 {
		_, _ = h.signIn("name"+string(rune('a'+i)), "x")
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	if !h.ev.has(audit.LoginIPSourceUnavailable) {
		t.Fatal("应发 login.ip_source_unavailable")
	}
}

func TestSignIn_账号停用在口令对之后才报(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "", strongPassword)
	h.dir.setEnabled(id, false)
	if _, err := h.signIn("alice", "wrong password!"); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("口令错时不该透露停用: %v", err)
	}
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeAccountDisabled) {
		t.Fatalf("口令对了之后才报停用, 得到 %v", err)
	}
}

// 随迁 (gokit guard_test): 查用户故障是独立的码 —— 合并进凭据无效, 一次数据库故障看起来就是「所有人都输错了口令」。
func TestSignIn_查用户故障是独立的码(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "", strongPassword)
	h.dir.failFind = true
	_, err := h.signIn("alice", strongPassword)
	wantCode(t, err, localaccount.CodeLookupUnavailable)
	if errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatal("存储故障不能报成凭据无效")
	}
	if !errors.Is(err, errStoreDown) {
		t.Fatal("底层原因应留在错误链里 (给日志)")
	}
}

func TestSignIn_bcrypt存量登录成功即升级(t *testing.T) {
	h := newHarness(t)
	legacy, err := bcrypt.GenerateFromPassword([]byte(strongPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	id := h.dir.add("alice", "", false, string(legacy))
	changed := time.Date(2029, 5, 6, 7, 8, 9, 0, time.UTC)
	h.dir.rows[id].password.ChangedAt = changed
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	rec := h.dir.password(id)
	if !strings.HasPrefix(rec.Hash, "$argon2id$") || !rec.ChangedAt.Equal(changed) {
		t.Fatalf("应升级成 argon2id 且修改时刻不变 (升级不是改口令): %+v", rec)
	}
	if !h.ev.has(audit.PasswordRehashed) {
		t.Fatal("应发 password.rehashed")
	}
	step, err = h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}

// 待办 ①: 口令记录的 MustChange → 必须改口令; 改完踢掉这个账号的全部会话、推进纪元、通知本人。
func TestSignIn_必须改口令(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	h.dir.setMustChange(id)
	ctx := context.Background()
	if _, err := h.sessions.CreateSession(ctx, localaccount.SessionRecord{UserID: id, ExpiresAt: h.clk.now().Add(time.Hour)}, []byte("old-session")); err != nil {
		t.Fatal(err)
	}
	step, err := h.signIn("alice", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction || step.Flow == "" || step.Done != nil ||
		!slices.Equal(step.Actions, []localaccount.RequiredAction{localaccount.ActionChangePassword}) {
		t.Fatalf("应得到「必须改口令」这项待办: %+v (%v)", step, err)
	}
	if !h.ev.has(audit.SignInActionRequired) {
		t.Fatal("应发 signin.action_required")
	}
	_, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("short"))
	if e := wantCode(t, err, localaccount.CodePasswordRejected); len(e.Problems) == 0 || e.Problems[0].Problem != localaccount.ProblemTooShort {
		t.Fatalf("应列出问题: %+v", e)
	}
	_, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("alice@example.com"))
	wantCode(t, err, localaccount.CodePasswordRejected)
	h.clk.advance(time.Second)
	done, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("a brand new passphrase"))
	mustDone(t, done, err, id)
	if done.Advice == nil || done.Advice.Checked {
		t.Fatalf("设了新口令的那一步带泄露检查的结论: %+v", done.Advice)
	}
	if rec := h.dir.password(id); rec.MustChange || !rec.ChangedAt.Equal(h.clk.now()) {
		t.Fatalf("改完 MustChange 应清掉、修改时刻是现在: %+v", rec)
	}
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 0 {
		t.Fatalf("拿旧口令登进来的会话应被踢掉: %d 条", len(list))
	}
	if epoch, ok, _ := h.epochs.LoadEpoch(ctx, string(id)); !ok || !epoch.After(h.clk.now()) {
		t.Fatalf("吊销纪元应推到改口令那一秒之后: %v %v", epoch, ok)
	}
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("another passphrase")); !errors.Is(err, localaccount.CodeFlowExpired) {
		t.Fatalf("走完的流程句柄不能再用: %v", err)
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticePasswordChanged || m.Subject == "" || m.Locale != "en" {
		t.Fatalf("应通知口令已改: %+v", m)
	}
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatal("旧口令应不能再用")
	}
	step, err = h.signIn("alice", "a brand new passphrase")
	mustDone(t, step, err, id)
}

// 待办 ②: Policy.RequireVerifiedEmail → 必须验邮箱。码发到账号的地址 (或要加上的地址), 交码完成。
func TestSignIn_必须验邮箱(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.RequireVerifiedEmail = true })
	ctx := context.Background()
	hash, _ := localaccount.HashPasswordForTest(ctx, h.a, strongPassword)
	id := h.dir.add("alice", "alice@example.com", false, hash)
	step, err := h.signIn("alice", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction || !slices.Equal(step.Actions, []localaccount.RequiredAction{localaccount.ActionVerifyEmail}) {
		t.Fatalf("应得到「必须验邮箱」: %+v (%v)", step, err)
	}
	if err := h.a.SignIn.SendVerificationCode(ctx, step.Flow, "elsewhere@example.com"); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("账号已有邮箱时不能借这项待办换成别的地址: %v", err)
	}
	if err := h.a.SignIn.SendVerificationCode(ctx, step.Flow, ""); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.EmailCode("000000")); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码不对: %v", err)
	}
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword(strongPassword)); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("不在流程里的待办: %v", err)
	}
	done, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.EmailCode(code))
	mustDone(t, done, err, id)
	if ids := h.dir.identifiers(id); !slices.Contains(ids, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "alice@example.com", Verified: true}) {
		t.Fatalf("邮箱应记成已验证: %+v", ids)
	}
	step, err = h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)

	// 账号没有邮箱: 给出要加上的地址
	bob := h.dir.add("bob", "", false, hash)
	step, _ = h.signIn("bob", strongPassword)
	if err := h.a.SignIn.SendVerificationCode(ctx, step.Flow, ""); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("没有邮箱又没给地址: %v", err)
	}
	if err := h.a.SignIn.SendVerificationCode(ctx, step.Flow, " Bob@Example.COM "); err != nil {
		t.Fatal(err)
	}
	done, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.EmailCode(h.codeFor("Bob@example.com")))
	mustDone(t, done, err, bob)
	if ids := h.dir.identifiers(bob); !slices.Contains(ids, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "Bob@example.com", Verified: true}) {
		t.Fatalf("加上的地址应记成已验证 (域名转小写): %+v", ids)
	}

	// 要加上的地址已属别的账号 (表里没有唯一约束): 库自己先查, 回 email_taken
	h.dir.duplicateEmails = true
	h.clk.advance(2 * time.Minute) // 同一地址发码的冷却
	carol := h.dir.add("carol", "", false, hash)
	step, _ = h.signIn("carol", strongPassword)
	if err := h.a.SignIn.SendVerificationCode(ctx, step.Flow, "Bob@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.EmailCode(h.codeFor("Bob@example.com"))); !errors.Is(err, localaccount.CodeEmailTaken) {
		t.Fatalf("已属别人的地址: %v", err)
	}
	if ids := h.dir.identifiers(carol); len(ids) != 1 {
		t.Fatalf("别人的地址被记到了这个账号上: %+v", ids)
	}
}

// 待办 ③: 应用的钩子。应用自己的待办由应用做完再告诉库; 库自己的待办不能这样跳过。
func TestSignIn_应用的待办钩子(t *testing.T) {
	var got localaccount.Authentication
	h := newHarness(t, func(c *localaccount.Config) {
		c.Hooks.RequiredActions = func(_ context.Context, u *account.User, auth localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			got = auth
			if u.Username == "alice" {
				return []localaccount.RequiredAction{"accept_terms"}, nil
			}
			return nil, nil
		}
	})
	id := h.user("alice", "", strongPassword)
	ctx := context.Background()
	step, err := h.signIn("alice", strongPassword)
	if err != nil || step.State != localaccount.StepNeedAction || !slices.Equal(step.Actions, []localaccount.RequiredAction{"accept_terms"}) {
		t.Fatalf("应得到应用的待办: %+v (%v)", step, err)
	}
	if got.UserID != id || !slices.Equal(got.Methods, []localaccount.MethodKind{localaccount.MethodPassword}) {
		t.Fatalf("钩子应拿到到此为止的认证结果: %+v", got)
	}
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.ActionCompleted(localaccount.ActionChangePassword)); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("库自己的待办不能用 ActionCompleted 跳过: %v", err)
	}
	done, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.ActionCompleted("accept_terms"))
	mustDone(t, done, err, id)

	// 钩子要求了库自己的待办 (这里是必须开第二因素): 应用不能自己宣布它做完了
	reserved := newHarness(t, func(c *localaccount.Config) {
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return []localaccount.RequiredAction{localaccount.ActionEnableSecondFactor}, nil
		}
	})
	reserved.user("alice", "", strongPassword)
	step, _ = reserved.signIn("alice", strongPassword)
	if _, err := reserved.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.ActionCompleted(localaccount.ActionEnableSecondFactor)); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("库自己的待办不能用 ActionCompleted 跳过: %v", err)
	}

	h2 := newHarness(t, func(c *localaccount.Config) {
		c.Hooks.RequiredActions = func(context.Context, *account.User, localaccount.Authentication) ([]localaccount.RequiredAction, error) {
			return nil, errors.New("钩子出错")
		}
	})
	h2.user("alice", "", strongPassword)
	if _, err := h2.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeLookupUnavailable) {
		t.Fatalf("钩子出错时这次登录失败: %v", err)
	}
}

// 一条流程上的失败有上限 (默认 5): 到了就作废, 从登录重来。
func TestSignIn_流程失败次数有上限(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "", strongPassword)
	h.dir.setMustChange(id)
	step, _ := h.signIn("alice", strongPassword)
	ctx := context.Background()
	var err error
	for i := range 5 {
		_, err = h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("short"))
		if i < 4 && !errors.Is(err, localaccount.CodePasswordRejected) {
			t.Fatalf("第 %d 次: %v", i+1, err)
		}
	}
	if !errors.Is(err, localaccount.CodeFlowExpired) || !h.ev.has(audit.FlowExhausted) {
		t.Fatalf("第 5 次失败流程应作废并发 flow.exhausted: %v", err)
	}
	if _, err := h.a.SignIn.ResolveAction(ctx, step.Flow, localaccount.NewPassword("a brand new passphrase")); !errors.Is(err, localaccount.CodeFlowExpired) {
		t.Fatalf("作废之后不能再用: %v", err)
	}
	if _, err := h.a.SignIn.ResolveAction(ctx, "made-up", localaccount.NewPassword("a brand new passphrase")); !errors.Is(err, localaccount.CodeFlowExpired) {
		t.Fatalf("编造的句柄: %v", err)
	}
}

// 数据里有「必须改口令」, 配置却没有 Flows: 报配置问题, 不放行 (放行等于跳过待办)。
func TestSignIn_有待办却没配Flows(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Flows = nil })
	id := h.user("alice", "", strongPassword)
	h.dir.setMustChange(id)
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("期望 misconfigured, 得到 %v", err)
	}
}

type fakeChallenge struct {
	calls int
	err   error
}

func (f *fakeChallenge) VerifyChallenge(_ context.Context, req localaccount.ChallengeRequest) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	if req.Token != "ok" {
		return errors.New("人机验证没过")
	}
	return nil
}

// 人机验证: 默认只在来源维度计数过半之后要求; 没过 → challenge_failed, 不计数、不查人。
func TestSignIn_人机验证(t *testing.T) {
	ch := &fakeChallenge{}
	h := newHarness(t, func(c *localaccount.Config) { c.Challenge = ch })
	id := h.user("alice", "", strongPassword)
	half := h.a.ThrottleRules().SourceThreshold / 2
	for i := range half {
		if _, err := h.signIn("name"+strconv.Itoa(i), "x"); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if ch.calls != 0 {
		t.Fatalf("计数过半之前不该要求人机验证 (调了 %d 次)", ch.calls)
	}
	finds := h.dir.finds
	if _, err := h.signIn("alice", strongPassword); !errors.Is(err, localaccount.CodeChallengeFailed) {
		t.Fatalf("过半之后要人机验证: %v", err)
	}
	if h.dir.finds != finds || !h.ev.has(audit.ChallengeFailed) {
		t.Fatal("人机验证没过时不该查人, 应发 challenge.failed")
	}
	step, err := h.a.SignIn.WithPassword(context.Background(), localaccount.PasswordSignIn{Identifier: "alice", Password: strongPassword, Challenge: "ok"})
	mustDone(t, step, err, id)

	ch.err = localaccount.ErrChallengeUnavailable
	h.source = "203.0.113.50"
	for i := range half {
		_, _ = h.signIn("other"+strconv.Itoa(i), "x")
	}
	step, err = h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
	if !h.ev.has(audit.ChallengeUnavailable) {
		t.Fatal("服务不可用默认放行并发降级事件")
	}
}

func TestSignIn_上游汇入同一个出口(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.RequireVerifiedEmail = true })
	ctx := context.Background()
	id := h.dir.add("alice", "alice@example.com", true, "")
	h.dir.link(id, "example", "sub-a")
	at := h.clk.now().Add(-time.Second)
	step, err := h.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: id, Provider: "example", Subject: "sub-a", At: at, AMR: []string{"pwd"}})
	auth := mustDone(t, step, err, id)
	if !slices.Equal(auth.Methods, []localaccount.MethodKind{localaccount.MethodUpstream}) || !slices.Equal(auth.AMR, []string{"pwd"}) || !auth.At.Equal(at) || auth.Level != localaccount.AssuranceAAL1 {
		t.Fatalf("上游的认证结果: %+v", auth)
	}
	step, err = h.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: id, Provider: "example", Subject: "sub-a", AMR: []string{"pwd", "otp", "mfa"}})
	if auth := mustDone(t, step, err, id); auth.Level != localaccount.AssuranceAAL2 {
		t.Fatalf("上游声明了多因素应到二级: %+v", auth)
	}
	unverified := h.dir.add("bob", "bob@example.com", false, "")
	h.dir.link(unverified, "example", "sub-b")
	step, err = h.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: unverified, Provider: "example", Subject: "sub-b"})
	if err != nil || step.State != localaccount.StepNeedAction || !slices.Equal(step.Actions, []localaccount.RequiredAction{localaccount.ActionVerifyEmail}) {
		t.Fatalf("上游登录同样要做待办: %+v (%v)", step, err)
	}
	if _, err := h.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: id, Provider: "example", Subject: "sub-b"}); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("别人的上游身份: %v", err)
	}
	h.dir.setEnabled(id, false)
	if _, err := h.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: id, Provider: "example", Subject: "sub-a"}); !errors.Is(err, localaccount.CodeAccountDisabled) {
		t.Fatalf("停用的账号: %v", err)
	}
	none := newHarness(t, func(c *localaccount.Config) { c.Identities = nil })
	if _, err := none.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: "u-404", Provider: "example", Subject: "sub-x"}); !errors.Is(err, localaccount.CodeAccountDisabled) {
		t.Fatalf("不存在的账号 (应用不给 Identities 时库核对不了绑定): %v", err)
	}
	for name, req := range map[string]localaccount.UpstreamSignIn{
		"缺用户编号": {Provider: "example", Subject: "sub-a"},
		"缺上游编号": {UserID: id, Provider: "example"},
	} {
		if _, err := h.a.SignIn.WithUpstream(ctx, req); !errors.Is(err, localaccount.CodeInvalidRequest) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestSignIn_没配口令(t *testing.T) {
	a, err := localaccount.NewAccounts(localaccount.Config{Users: newDirectory(), Flows: memstore.NewFlows()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SignIn.WithPassword(context.Background(), localaccount.PasswordSignIn{Identifier: "a", Password: "b"}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("没配口令: %v", err)
	}
}

// 随迁 (gokit TestContentSentinel): 只在凭据内容上不同的输入, 回答必须完全相同 (码与结构化字段)。
// 每组用不同的来源, 不让来源维度在组间生效 —— 否则哨兵会在「防护正常工作」时误报。
func TestSignIn_内容哨兵(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "", strongPassword)
	h.dir.add("federated", "", false, "")
	seen := map[string]bool{}
	for i, in := range []struct{ name, password string }{
		{"nobody", "x"}, {"alice", "wrong"}, {"federated", "anything"}, {"", ""}, {"alice", ""},
		{"ALICE", "wrong"}, {"alice", strings.Repeat("\x00", 200)}, {"alice", strings.Repeat("a", 5000)},
	} {
		h.source = "192.0.2." + strconv.Itoa(i+1)
		step, err := h.signIn(in.name, in.password)
		var e *localaccount.Error
		errors.As(err, &e)
		key := "nil"
		if e != nil {
			key = string(e.Code) + "|" + string(e.Dimension) + "|" + e.RetryAfter.String() + "|" + strconv.Itoa(len(e.Problems))
		}
		if step != nil {
			key += "|step"
		}
		seen[key] = true
	}
	if len(seen) != 1 || !seen["invalid_credentials||0s|0"] {
		t.Fatalf("凭据相关的失败必须无法区分, 得到 %v", seen)
	}
}
