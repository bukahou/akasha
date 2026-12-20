package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

func (h *harness) session(id account.UserID, refresh string) localaccount.SessionRecord {
	h.t.Helper()
	rec, err := h.sessions.CreateSession(context.Background(), localaccount.SessionRecord{UserID: id, ExpiresAt: h.clk.now().Add(time.Hour)}, []byte(refresh))
	if err != nil {
		h.t.Fatal(err)
	}
	return rec
}

func (h *harness) change(id account.UserID, current, next, keep string) (*localaccount.PasswordChanged, error) {
	return h.a.Password.Change(context.Background(), localaccount.PasswordChange{UserID: id, Current: current, New: next, KeepSession: keep})
}

// 随迁 (gokit password_guard_test、reissue_window_test): 改口令吊销其它会话、留下当前设备; 纪元推到改口令那一秒的
// 下一秒起点 —— 同一秒签给别的设备的令牌失效, 按 ReissueAt 重签的不受影响。
func TestPasswordChange_吊销其它会话并给当前设备留出重签时刻(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	current := h.session(id, "here")
	h.session(id, "elsewhere-1")
	h.session(id, "elsewhere-2")
	h.clk.advance(500 * time.Millisecond)
	changedAt := h.clk.now()
	out, err := h.change(id, strongPassword, "a brand new passphrase", current.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out.RevokedSessions != 2 {
		t.Fatalf("应吊销另外两条: %+v", out)
	}
	list, _ := h.sessions.ListUserSessions(ctx, id)
	if len(list) != 1 || list[0].ID != current.ID {
		t.Fatalf("应只留下当前设备: %+v", list)
	}
	epoch, ok, _ := h.epochs.LoadEpoch(ctx, string(id))
	if !ok || !epoch.Equal(out.ReissueAt) || !epoch.Equal(changedAt.Truncate(time.Second).Add(time.Second)) {
		t.Fatalf("纪元 = 重签时刻 = 改口令那一秒的下一秒起点: 纪元 %v, 重签 %v", epoch, out.ReissueAt)
	}
	sameSecond := changedAt.Truncate(time.Second)
	if !sameSecond.Before(epoch) || out.ReissueAt.Before(epoch) {
		t.Fatal("同一秒签给别的设备的令牌必须失效, 按 ReissueAt 重签的不失效")
	}
	if rec := h.dir.password(id); !rec.ChangedAt.Equal(changedAt) {
		t.Fatalf("修改时刻与哈希一起写: %+v", rec)
	}
	if ev, ok := h.ev.find(audit.PasswordChanged); !ok || ev.Count != 2 {
		t.Fatalf("password.changed: %+v", ev)
	}
	h.wait()
	if m := h.box.last(t, "alice@example.com"); m.Notice != messages.NoticePasswordChanged {
		t.Fatalf("通知: %+v", m)
	}
	step, err := h.signIn("alice", "a brand new passphrase")
	mustDone(t, step, err, id)

	// 没给当前会话: 全部吊销
	h.session(id, "another")
	out, err = h.change(id, "a brand new passphrase", "the third passphrase", "")
	if err != nil || out.RevokedSessions != 2 {
		t.Fatalf("没给当前会话时全部吊销: %+v (%v)", out, err)
	}
}

// 随迁: 旧口令的判据是库里有没有口令, 不是调用方传没传; 账号不存在与旧口令错误同一个回答。
func TestPasswordChange_旧口令(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "", strongPassword)
	noPassword := h.dir.add("bob", "", false, "")
	for name, c := range map[string]struct {
		id      account.UserID
		current string
	}{
		"旧口令错":      {id, "wrong password!"},
		"没交旧口令":     {id, ""},
		"账号没有口令":    {noPassword, ""},
		"账号不存在":     {"u-404", strongPassword},
		"没有口令却交了口令": {noPassword, strongPassword},
	} {
		if _, err := h.change(c.id, c.current, "a brand new passphrase", ""); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := h.change("", strongPassword, "a brand new passphrase", ""); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("没带用户编号: %v", err)
	}
	if rec := h.dir.password(noPassword); rec.Hash != "" {
		t.Fatal("没有口令的账号不能经 Change 设口令")
	}
}

func TestPasswordChange_停用的账号与新口令的策略(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.change(id, strongPassword, "alice@example.com", ""); !errors.Is(err, localaccount.CodePasswordRejected) {
		t.Fatalf("与邮箱相同的口令: %v", err)
	}
	h.dir.setEnabled(id, false)
	if _, err := h.change(id, "wrong password!", "a brand new passphrase", ""); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("口令错时不透露停用: %v", err)
	}
	if _, err := h.change(id, strongPassword, "a brand new passphrase", ""); !errors.Is(err, localaccount.CodeAccountDisabled) {
		t.Fatalf("停用的账号不许改口令: %v", err)
	}
}

// 随迁: 写库失败时没有副作用 (会话、纪元不动, 旧口令照旧)。
func TestPasswordChange_写库失败时没有副作用(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "", strongPassword)
	h.session(id, "here")
	h.dir.failSave = true
	if _, err := h.change(id, strongPassword, "a brand new passphrase", ""); !errors.Is(err, localaccount.CodeLookupUnavailable) {
		t.Fatalf("写库失败: %v", err)
	}
	h.dir.failSave = false
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 1 {
		t.Fatal("会话不该被动")
	}
	if _, ok, _ := h.epochs.LoadEpoch(ctx, string(id)); ok {
		t.Fatal("纪元不该被推进")
	}
	step, err := h.signIn("alice", strongPassword)
	mustDone(t, step, err, id)
}

type fakeBreach struct{ count int }

func (f fakeBreach) Check(context.Context, string) (localaccount.BreachResult, error) {
	if f.count < 0 {
		return localaccount.BreachResult{Verdict: localaccount.BreachUnknown}, errors.New("泄露库查不了")
	}
	return localaccount.BreachResult{Verdict: localaccount.BreachFound, Count: f.count}, nil
}

func (fakeBreach) Kind() string { return "fake" }

// 随迁: 命中泄露库默认警告放行 (提示带出现次数); 策略可改成拒绝; 查不了时放行并发降级事件。
func TestPasswordChange_泄露检查(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Policy.Password.Breach = fakeBreach{count: 42} })
	id := h.user("alice", "", strongPassword)
	out, err := h.change(id, strongPassword, "a brand new passphrase", "")
	if err != nil || out.Advice == nil || !out.Advice.Breached || out.Advice.BreachCount != 42 || !out.Advice.Checked {
		t.Fatalf("警告放行: %+v (%v)", out, err)
	}
	if ev, ok := h.ev.find(audit.PasswordBreached); !ok || ev.Count != 42 {
		t.Fatalf("password.breached: %+v", ev)
	}
	strict := newHarness(t, func(c *localaccount.Config) {
		c.Policy.Password.Breach, c.Policy.Password.RejectBreached = fakeBreach{count: 3}, true
	})
	sid := strict.user("alice", "", strongPassword)
	_, err = strict.change(sid, strongPassword, "a brand new passphrase", "")
	if e := wantCode(t, err, localaccount.CodePasswordRejected); e.Problems[0].Problem != localaccount.ProblemBreached || e.Problems[0].Params["count"] != 3 {
		t.Fatalf("拒绝: %+v", e.Problems)
	}
	down := newHarness(t, func(c *localaccount.Config) { c.Policy.Password.Breach = fakeBreach{count: -1} })
	did := down.user("alice", "", strongPassword)
	out, err = down.change(did, strongPassword, "a brand new passphrase", "")
	if err != nil || out.Advice.Checked || !down.ev.has(audit.PasswordBreachCheckUnavailable) {
		t.Fatalf("查不了时放行并发降级事件, 提示里 Checked 为 false: %+v (%v)", out, err)
	}
}

// 设口令: 给只有上游身份的账号加一个, 要近期认证。
func TestPasswordSet(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.dir.add("bob", "bob@example.com", true, "")
	h.session(id, "here")
	fresh := localaccount.Authentication{UserID: id, At: h.clk.now().Add(-time.Minute), Level: localaccount.AssuranceAAL1, Methods: []localaccount.MethodKind{localaccount.MethodUpstream}}
	for name, proof := range map[string]localaccount.Authentication{
		"不够新":  {UserID: id, At: h.clk.now().Add(-11 * time.Minute), Level: localaccount.AssuranceAAL1},
		"没有等级": {UserID: id, At: h.clk.now()},
		"没有人":  {At: h.clk.now(), Level: localaccount.AssuranceAAL1},
		"来自将来": {UserID: id, At: h.clk.now().Add(2 * time.Minute), Level: localaccount.AssuranceAAL1},
	} {
		if _, err := h.a.Password.Set(ctx, proof, strongPassword); !errors.Is(err, localaccount.CodeReauthRequired) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := h.a.Password.Set(ctx, fresh, "bob"); !errors.Is(err, localaccount.CodePasswordRejected) {
		t.Fatalf("策略照样过: %v", err)
	}
	out, err := h.a.Password.Set(ctx, fresh, strongPassword)
	if err != nil || out.RevokedSessions != 0 || !out.ReissueAt.IsZero() {
		t.Fatalf("设口令不吊销会话: %+v (%v)", out, err)
	}
	if list, _ := h.sessions.ListUserSessions(ctx, id); len(list) != 1 {
		t.Fatal("会话不该被动")
	}
	if !h.ev.has(audit.PasswordInitialized) {
		t.Fatal("应发 password.initialized")
	}
	h.wait()
	if m := h.box.last(t, "bob@example.com"); m.Notice != messages.NoticePasswordSet {
		t.Fatalf("通知: %+v", m)
	}
	step, err := h.signIn("bob", strongPassword)
	mustDone(t, step, err, id)
	if _, err := h.a.Password.Set(ctx, fresh, "another passphrase"); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("已有口令: %v", err)
	}
	if _, err := h.a.Password.Set(ctx, localaccount.Authentication{UserID: "u-404", At: h.clk.now(), Level: localaccount.AssuranceAAL1}, strongPassword); !errors.Is(err, localaccount.CodeUserNotFound) {
		t.Fatalf("用户不存在: %v", err)
	}

	strict := newHarness(t, func(c *localaccount.Config) { c.Policy.NoPasswordOnUpstreamAccounts = true })
	sid := strict.dir.add("bob", "", false, "")
	if _, err := strict.a.Password.Set(ctx, localaccount.Authentication{UserID: sid, At: strict.clk.now(), Level: localaccount.AssuranceAAL1}, strongPassword); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("策略不许: %v", err)
	}
}
