package localaccount_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// stale 一份已经过了近期认证窗口 (默认 10 分钟) 的认证结果。
func (h *harness) stale(id string) localaccount.Authentication {
	return localaccount.Authentication{UserID: accountID(id), At: h.clk.now().Add(-11 * time.Minute), Level: localaccount.AssuranceAAL1,
		Methods: []localaccount.MethodKind{localaccount.MethodPassword}}
}

func TestStepUp_够新就直接走完(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	cur := localaccount.Authentication{UserID: id, At: h.clk.now().Add(-9 * time.Minute), Level: localaccount.AssuranceAAL1}
	step, err := h.a.StepUp.Begin(context.Background(), localaccount.StepUpRequest{Current: cur})
	if auth := mustDone(t, step, err, id); !auth.At.Equal(cur.At) {
		t.Fatalf("够新时原样交回: %+v", auth)
	}
}

func TestStepUp_口令(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	step, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
	if err != nil || step.State != localaccount.StepNeedFactor || step.Flow == "" ||
		!slices.Equal(step.Offered, []localaccount.MethodKind{localaccount.MethodPassword, localaccount.MethodEmailCode}) {
		t.Fatalf("不够新时要再认证一次, 给出账号能用的方式: %+v (%v)", step, err)
	}
	if _, err := h.a.StepUp.WithPassword(ctx, step.Flow, "wrong password!"); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("口令不对: %v", err)
	}
	h.clk.advance(time.Second)
	done, err := h.a.StepUp.WithPassword(ctx, step.Flow, strongPassword)
	auth := mustDone(t, done, err, id)
	if !auth.At.Equal(h.clk.now()) || !slices.Equal(auth.Methods, []localaccount.MethodKind{localaccount.MethodPassword}) {
		t.Fatalf("新的认证结果应是现在、用的是口令: %+v", auth)
	}
	if ev, ok := h.ev.find(audit.StepUpCompleted); !ok || ev.UserID != id || ev.Method != "password" {
		t.Fatalf("stepup.completed: %+v", ev)
	}
	if _, err := h.a.StepUp.WithPassword(ctx, step.Flow, strongPassword); !errors.Is(err, localaccount.CodeFlowExpired) {
		t.Fatalf("走完的句柄不能再用: %v", err)
	}
}

// 再交口令与登录共用账号维度的计数: 已登录的人 (会话被盗也算) 不能借近期认证无限猜口令。
func TestStepUp_口令与登录共用计数(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	for i := range 10 {
		step, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.a.StepUp.WithPassword(ctx, step.Flow, "wrong password!"); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Fatalf("第 %d 次: %v", i+1, err)
		}
	}
	step, _ := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
	if _, err := h.a.StepUp.WithPassword(ctx, step.Flow, strongPassword); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("锁住之后口令对也拒绝: %v", err)
	}
	for _, name := range []string{"alice", "alice@example.com"} {
		if _, err := h.signIn(name, strongPassword); !errors.Is(err, localaccount.CodeThrottled) {
			t.Fatalf("用 %s 登录也应被锁: %v", name, err)
		}
	}
}

func TestStepUp_邮箱确认码(t *testing.T) {
	h := newHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	ctx := context.Background()
	step, _ := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
	if err := h.a.StepUp.SendEmailCode(ctx, step.Flow); err != nil {
		t.Fatal(err)
	}
	code := h.codeFor("alice@example.com")
	if _, err := h.a.StepUp.WithEmailCode(ctx, step.Flow, "000000"); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("码不对: %v", err)
	}
	done, err := h.a.StepUp.WithEmailCode(ctx, step.Flow, code)
	auth := mustDone(t, done, err, id)
	if !slices.Equal(auth.Methods, []localaccount.MethodKind{localaccount.MethodEmailCode}) || len(auth.AMR) != 0 || auth.Level != localaccount.AssuranceAAL1 {
		t.Fatalf("邮箱确认码只到一级、不进 amr: %+v", auth)
	}
	// 码只能用一次
	step, _ = h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id))})
	if _, err := h.a.StepUp.WithEmailCode(ctx, step.Flow, code); !errors.Is(err, localaccount.CodeInvalidCode) {
		t.Fatalf("用过的码: %v", err)
	}
	// 发码受限量约束 (同一地址 60 秒冷却)
	h.clk.advance(61 * time.Second)
	if err := h.a.StepUp.SendEmailCode(ctx, step.Flow); err != nil {
		t.Fatal(err)
	}
	if err := h.a.StepUp.SendEmailCode(ctx, step.Flow); !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("冷却期内再发: %v", err)
	}
}

func TestStepUp_只有给出的方式能用(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	upstreamOnly := h.dir.add("bob", "", false, "")
	if _, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(upstreamOnly))}); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("一种方式都没有: %v", err)
	}
	h.dir.link(upstreamOnly, "example", "sub-1")
	step, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(upstreamOnly))})
	if err != nil || !slices.Equal(step.Offered, []localaccount.MethodKind{localaccount.MethodUpstream}) {
		t.Fatalf("只有上游: %+v (%v)", step, err)
	}
	if _, err := h.a.StepUp.WithPassword(ctx, step.Flow, "anything at all"); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("没给出的方式: %v", err)
	}
	if err := h.a.StepUp.SendEmailCode(ctx, step.Flow); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("没给出的方式: %v", err)
	}
	signIn, _ := h.a.SignIn.WithUpstream(ctx, localaccount.UpstreamSignIn{UserID: upstreamOnly, Provider: "example", Subject: "sub-1"})
	if signIn.State != localaccount.StepDone {
		t.Fatal("准备: 上游登录应直接走完")
	}
	// 登录流程的句柄不能拿来走近期认证 (种类不对按过期)
	h.dir.setMustChange(h.user("carol", "", strongPassword))
	carol, _ := h.signIn("carol", strongPassword)
	if _, err := h.a.StepUp.WithPassword(ctx, carol.Flow, strongPassword); !errors.Is(err, localaccount.CodeFlowExpired) {
		t.Fatalf("登录流程的句柄: %v", err)
	}
}

func TestStepUp_上游(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.dir.add("bob", "", false, "")
	other := h.dir.add("eve", "", false, "")
	h.dir.link(id, "example", "sub-1")
	begin := func(want localaccount.AssuranceLevel) *localaccount.Step {
		step, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id)), Want: want})
		if err != nil {
			t.Fatal(err)
		}
		return step
	}
	step := begin(0)
	h.dir.link(other, "example", "sub-2")
	for name, req := range map[string]localaccount.UpstreamSignIn{
		"别的账号":  {UserID: other, Provider: "example", Subject: "sub-2"},
		"没绑的上游": {UserID: id, Provider: "elsewhere", Subject: "sub-1"},
		"同一个上游的另一个人 (别人的编号)": {UserID: id, Provider: "example", Subject: "sub-2"},
		"开始之前的认证":            {UserID: id, Provider: "example", Subject: "sub-1", At: h.clk.now().Add(-time.Minute)},
	} {
		if _, err := h.a.StepUp.WithUpstream(ctx, step.Flow, req); !errors.Is(err, localaccount.CodeInvalidCredentials) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := h.a.StepUp.WithUpstream(ctx, step.Flow, localaccount.UpstreamSignIn{UserID: id, Provider: "example"}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("没带上游编号: %v", err)
	}
	done, err := h.a.StepUp.WithUpstream(ctx, step.Flow, localaccount.UpstreamSignIn{UserID: id, Provider: "example", Subject: "sub-1"})
	if auth := mustDone(t, done, err, id); !slices.Equal(auth.Methods, []localaccount.MethodKind{localaccount.MethodUpstream}) {
		t.Fatalf("上游再认证: %+v", auth)
	}
	// 要二级: 上游声明了多因素才够
	step = begin(localaccount.AssuranceAAL2)
	done, err = h.a.StepUp.WithUpstream(ctx, step.Flow, localaccount.UpstreamSignIn{UserID: id, Provider: "example", Subject: "sub-1", AMR: []string{"pwd", "mfa"}})
	if auth := mustDone(t, done, err, id); auth.Level != localaccount.AssuranceAAL2 {
		t.Fatalf("要二级: %+v", auth)
	}
}

// 要二级而账号只有口令: 口令过了也到不了, 说清楚 (不留一个走不下去的句柄)。
func TestStepUp_到不了要的等级(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Messages = nil })
	id := h.user("alice", "", strongPassword)
	ctx := context.Background()
	step, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{Current: h.stale(string(id)), Want: localaccount.AssuranceAAL2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.a.StepUp.WithPassword(ctx, step.Flow, strongPassword); !errors.Is(err, localaccount.CodeMethodNotAllowed) {
		t.Fatalf("口令一种到不了二级: %v", err)
	}
	if _, err := h.a.StepUp.Begin(ctx, localaccount.StepUpRequest{}); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("没带认证结果: %v", err)
	}
}
