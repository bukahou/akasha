package localaccount_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

// issuer 应用的 IssueAccess 替身: 记下每一次签发; fail 为 true 时签不出。
type issuer struct {
	mu    sync.Mutex
	calls []issued
	fail  atomic.Bool
}

type issued struct {
	info localaccount.SessionInfo
	at   time.Time
}

func (i *issuer) issue(_ context.Context, s localaccount.SessionInfo, at time.Time) (string, time.Time, error) {
	if i.fail.Load() {
		return "", time.Time{}, errors.New("签发服务不可用 (测试注入)")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.calls = append(i.calls, issued{s, at})
	return "access-" + s.SessionID, at.Add(15 * time.Minute), nil
}

// count 签过几张。
func (i *issuer) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.calls)
}

func (i *issuer) last(t *testing.T) issued {
	t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.calls) == 0 {
		t.Fatal("没有签过 access")
	}
	return i.calls[len(i.calls)-1]
}

// sessionHarness 库管会话的一套 (Revoker 换成 Sessions)。
func newSessionHarness(t *testing.T, mutate ...func(c *localaccount.Config)) (*harness, *issuer) {
	t.Helper()
	iss := &issuer{}
	h := newHarness(t, append([]func(c *localaccount.Config){func(c *localaccount.Config) {
		c.Revoker, c.IssueAccess = nil, iss.issue
		c.Sessions = memstore.NewSessions(memstore.WithClock(c.Clock))
		c.Keys.RefreshTokens.Current = bytes.Repeat([]byte{11}, 32) // 只在开着重用宽限时用到
	}}, mutate...)...)
	return h, iss
}

func (h *harness) start(id account.UserID) *localaccount.SessionTokens {
	h.t.Helper()
	tok, err := h.a.Sessions.Start(context.Background(), localaccount.SessionStart{Auth: h.proof(id), Device: localaccount.Device{Description: "test", Source: "203.0.113.9"}})
	if err != nil {
		h.t.Fatal(err)
	}
	return tok
}

func (h *harness) refresh(token string) (*localaccount.SessionTokens, error) {
	return h.a.Sessions.Refresh(context.Background(), localaccount.SessionRefresh{RefreshToken: token})
}

// 随迁 (gokit session_guard_test): 建会话签第一张 access (带 sid 与认证信息); 续期用一次即轮换;
// 旧的再来一次 = 重放 → 这个用户的全部会话吊销、纪元推进, 别的用户不受影响。
func TestSessions_建立续期与重放(t *testing.T) {
	h, iss := newSessionHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	bob := h.user("bob", "bob@example.com", strongPassword)
	first := h.start(id)
	if first.RefreshToken == "" || first.Session.ID == "" || first.AccessToken != "access-"+first.Session.ID {
		t.Fatalf("建会话: %+v", first)
	}
	if got := iss.last(t).info; got.UserID != id || !slices.Equal(got.Auth.AMR, []string{"pwd"}) || got.Auth.Level != localaccount.AssuranceAAL1 {
		t.Fatalf("签发拿到的信息: %+v", got)
	}
	other := h.start(id)
	bobs := h.start(bob)
	h.clk.advance(time.Minute)
	next, err := h.refresh(first.RefreshToken)
	if err != nil || next.RefreshToken == first.RefreshToken || next.Session.ID != first.Session.ID {
		t.Fatalf("续期: %+v (%v)", next, err)
	}
	if !next.Session.ExpiresAt.Equal(h.clk.now().Truncate(time.Second).Add(30 * 24 * time.Hour)) {
		t.Fatalf("过期时刻应滚动: %v", next.Session.ExpiresAt)
	}
	// 重放
	if _, err := h.refresh(first.RefreshToken); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("重放: %v", err)
	}
	if ev, ok := h.ev.find(audit.SessionReplayDetected); !ok || ev.UserID != id || ev.Count != 2 {
		t.Fatalf("session.replay_detected: %+v", ev)
	}
	for _, tok := range []string{next.RefreshToken, other.RefreshToken} {
		if _, err := h.refresh(tok); err == nil {
			t.Fatal("重放之后这个用户还有活着的会话")
		}
	}
	if _, ok, _ := h.epochs.LoadEpoch(context.Background(), string(id)); !ok {
		t.Fatal("重放之后没推进纪元")
	}
	if _, err := h.refresh(bobs.RefreshToken); err != nil {
		t.Fatalf("别的用户受了牵连: %v", err)
	}
}

func TestSessions_并发续期只有一方成功(t *testing.T) {
	h, _ := newSessionHarness(t)
	tok := h.start(h.user("alice", "alice@example.com", strongPassword)).RefreshToken
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.refresh(tok); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("并发 20 次续期成功了 %d 次, 必须正好 1 次", ok.Load())
	}
}

// failingRotate 轮换时存储故障的会话存储。
type failingRotate struct {
	*memstore.Sessions
	fail bool
}

func (s *failingRotate) RotateSession(ctx context.Context, o, n localaccount.RefreshHashes, e, at time.Time, d localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	if s.fail {
		return localaccount.SessionRecord{}, localaccount.RotateUnknown, errStoreDown
	}
	return s.Sessions.RotateSession(ctx, o, n, e, at, d)
}

// 存储故障不当重放 (一次数据库抖动不能变成一批用户被吊销); 签不出 access 时 refresh 不动, 原样重试能成。
func TestSessions_故障时什么都不动(t *testing.T) {
	var store *failingRotate
	h, iss := newSessionHarness(t, func(c *localaccount.Config) {
		store = &failingRotate{Sessions: memstore.NewSessions(memstore.WithClock(c.Clock))}
		c.Sessions = store
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	tok := h.start(id).RefreshToken
	store.fail = true
	if _, err := h.refresh(tok); !errors.Is(err, localaccount.CodeLookupUnavailable) {
		t.Fatalf("存储故障: %v", err)
	}
	store.fail = false
	if h.ev.has(audit.SessionReplayDetected) {
		t.Fatal("存储故障被当成了重放")
	}
	iss.fail.Store(true)
	if _, err := h.refresh(tok); !errors.Is(err, localaccount.CodeLookupUnavailable) {
		t.Fatalf("签不出 access: %v", err)
	}
	iss.fail.Store(false)
	if _, err := h.refresh(tok); err != nil {
		t.Fatalf("签发失败之后原样重试: %v", err)
	}
	// 建会话时签不出: 刚建的那条作废
	iss.fail.Store(true)
	if _, err := h.a.Sessions.Start(context.Background(), localaccount.SessionStart{Auth: h.proof(id)}); !errors.Is(err, localaccount.CodeLookupUnavailable) {
		t.Fatalf("建会话时签不出: %v", err)
	}
	if list, _ := h.a.Sessions.List(context.Background(), id); len(list) != 1 {
		t.Fatalf("签不出 access 的会话没作废: %d 条", len(list))
	}
}

func TestSessions_账号停用与时限(t *testing.T) {
	h, _ := newSessionHarness(t, func(c *localaccount.Config) {
		c.Policy.Sessions = localaccount.SessionPolicy{RefreshTTL: time.Hour, MaxLifetime: 3 * time.Hour, IdleTimeout: 50 * time.Minute}
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	tok := h.start(id).RefreshToken
	h.dir.setEnabled(id, false)
	if _, err := h.refresh(tok); !errors.Is(err, localaccount.CodeInvalidCredentials) || !h.ev.has(audit.SessionAccountInactive) {
		t.Fatalf("停用的账号续期: %v", err)
	}
	h.dir.setEnabled(id, true)
	if _, err := h.refresh(tok); err == nil {
		t.Fatal("停用时那条会话应已作废")
	}
	// 闲置上限
	h.ev.reset()
	idle := h.start(id).RefreshToken
	h.clk.advance(55 * time.Minute)
	if _, err := h.refresh(idle); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("闲置超过上限: %v", err)
	}
	if ev, ok := h.ev.find(audit.SessionRefreshRejected); !ok || ev.Reason != "idle" {
		t.Fatalf("事件: %+v", ev)
	}
	// 总时长上限: 每 40 分钟续一次, 续到 3 小时为止; 最后一次续出的过期时刻不超过上限
	life := h.start(id)
	created := life.Session.CreatedAt
	tok = life.RefreshToken
	for range 4 {
		h.clk.advance(40 * time.Minute)
		next, err := h.refresh(tok)
		if err != nil {
			t.Fatal(err)
		}
		if next.Session.ExpiresAt.After(created.Add(3 * time.Hour)) {
			t.Fatalf("过期时刻超过了总时长上限: %v", next.Session.ExpiresAt)
		}
		tok = next.RefreshToken
	}
	h.clk.advance(40 * time.Minute)
	if _, err := h.refresh(tok); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("超过总时长: %v", err)
	}
}

// 随迁: 登出 (自己的、别的设备的) 之后那条会话再来续期是正常事件 —— 只拒绝这一次, 不吊销其它会话;
// 登出其它设备之后当前会话照常续期; 按编号吊销必须核对用户 (防越权)。
func TestSessions_登出与踢设备(t *testing.T) {
	h, _ := newSessionHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	bob := h.user("bob", "bob@example.com", strongPassword)
	a1, a2, a3 := h.start(id), h.start(id), h.start(id)
	if err := h.a.Sessions.End(ctx, a1.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := h.refresh(a1.RefreshToken); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("登出之后续期: %v", err)
	}
	if h.ev.has(audit.SessionReplayDetected) {
		t.Fatal("登出之后续期被当成了重放")
	}
	if ev, ok := h.ev.find(audit.SessionRefreshRejected); !ok || ev.Reason != "logged_out" {
		t.Fatalf("事件: %+v", ev)
	}
	if err := h.a.Sessions.End(ctx, "no-such-token"); err != nil {
		t.Fatalf("登出是幂等的: %v", err)
	}
	// 越权: bob 吊销不了 alice 的会话
	if err := h.a.Sessions.Revoke(ctx, bob, a2.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.refresh(a2.RefreshToken); err != nil {
		t.Fatalf("别人按编号吊销了我的会话: %v", err)
	}
	list, _ := h.a.Sessions.List(ctx, id)
	if len(list) != 2 {
		t.Fatalf("列出: %d 条", len(list))
	}
	if _, err := h.a.Sessions.RevokeOthers(ctx, id, ""); !errors.Is(err, localaccount.CodeInvalidRequest) {
		t.Fatalf("keep 为空: %v", err)
	}
	if n, err := h.a.Sessions.RevokeOthers(ctx, id, a3.Session.ID); err != nil || n != 1 {
		t.Fatalf("登出其它设备: %d (%v)", n, err)
	}
	if _, err := h.refresh(a3.RefreshToken); err != nil {
		t.Fatalf("留下的会话应照常续期: %v", err)
	}
}

func TestSessions_重用宽限期(t *testing.T) {
	h, _ := newSessionHarness(t, func(c *localaccount.Config) { c.Policy.Sessions.RefreshReuseGrace = 30 * time.Second })
	id := h.user("alice", "alice@example.com", strongPassword)
	old := h.start(id).RefreshToken
	h.clk.advance(time.Minute)
	first, err := h.refresh(old)
	if err != nil {
		t.Fatal(err)
	}
	h.clk.advance(10 * time.Second)
	again, err := h.refresh(old)
	if err != nil || !h.ev.has(audit.SessionReuseGrace) {
		t.Fatalf("宽限期内拿旧令牌重试: %v", err)
	}
	if again.RefreshToken != first.RefreshToken || again.AccessToken == "" || !again.Session.RotatedAt.Equal(first.Session.RotatedAt) {
		t.Fatalf("宽限期内应交回同一张、会话的行不动: %+v", again.Session)
	}
	if _, err := h.refresh(again.RefreshToken); err != nil {
		t.Fatalf("宽限期内交回的令牌能用: %v", err)
	}
	h.clk.advance(31 * time.Second)
	if _, err := h.refresh(again.RefreshToken); err == nil {
		t.Fatal("被轮换掉的令牌过了宽限期还能用")
	}
	if !h.ev.has(audit.SessionReplayDetected) {
		t.Fatal("过了宽限期应按重放处理")
	}
}

// 登出所有人之后, 建立得更早的会话续不了; 与吊销同一秒续期, 新令牌的签发时刻定到纪元 (不当场失效)。
func TestSessions_纪元(t *testing.T) {
	h, iss := newSessionHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	keep := h.start(id)
	h.clk.advance(400 * time.Millisecond)
	out, err := h.change(id, strongPassword, "a brand new passphrase", keep.Session.ID)
	if err != nil {
		t.Fatal(err)
	}
	next, err := h.refresh(keep.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	checker := h.a.RevocationChecker()
	if !next.IssuedAt.Equal(out.ReissueAt) || checker.IsRevoked(ctx, id, iss.last(t).at) {
		t.Fatalf("与改口令同一秒续期: 签发时刻 %v, 纪元 %v", next.IssuedAt, out.ReissueAt)
	}
	h.clk.advance(2 * time.Second)
	if err := h.epochs.AdvanceEpoch(ctx, "", h.clk.now().Truncate(time.Second).Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.refresh(next.RefreshToken); !errors.Is(err, localaccount.CodeInvalidCredentials) {
		t.Fatalf("登出所有人之后: %v", err)
	}
	if ev, ok := h.ev.find(audit.SessionRefreshRejected); !ok || ev.Reason != "revoked_everyone" {
		t.Fatalf("事件: %+v", ev)
	}
	h.clk.advance(2 * time.Second)
	if _, err := h.refresh(h.start(id).RefreshToken); err != nil {
		t.Fatalf("之后新建的会话不受影响: %v", err)
	}
}

func TestSessions_建立与提升(t *testing.T) {
	h, iss := newSessionHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	stale := h.proof(id)
	h.clk.advance(11 * time.Minute)
	if _, err := h.a.Sessions.Start(ctx, localaccount.SessionStart{Auth: stale}); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("认证结果不够新: %v", err)
	}
	tok := h.start(id)
	h.clk.advance(20 * time.Minute)
	stepped := h.proof(id)
	stepped.Methods = []localaccount.MethodKind{localaccount.MethodEmailCode}
	bob := h.user("bob", "bob@example.com", strongPassword)
	if _, err := h.a.Sessions.Elevate(ctx, localaccount.SessionElevate{RefreshToken: tok.RefreshToken, Auth: h.proof(bob)}); !errors.Is(err, localaccount.CodeReauthRequired) {
		t.Fatalf("别人的认证结果: %v", err)
	}
	up, err := h.a.Sessions.Elevate(ctx, localaccount.SessionElevate{RefreshToken: tok.RefreshToken, Auth: stepped})
	if err != nil {
		t.Fatal(err)
	}
	if up.RefreshToken == tok.RefreshToken || !up.Session.AuthenticatedAt.Equal(stepped.At.Truncate(time.Second)) || !slices.Equal(up.Session.Methods, stepped.Methods) {
		t.Fatalf("提升之后: %+v", up.Session)
	}
	if got := iss.last(t).info.Auth; !got.At.Equal(up.Session.AuthenticatedAt) || len(got.AMR) != 0 {
		t.Fatalf("签发拿到的认证信息: %+v", got)
	}
	if _, err := h.refresh(tok.RefreshToken); err == nil {
		t.Fatal("提升之前的 refresh 还能用")
	}
}

// 吊销判定器: 用户纪元与全站纪元; 查不了放行并发降级事件; 没接纪元时每次发降级事件 (除非每次请求都核对会话)。
func TestRevocationChecker(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	epochs := memstore.NewEpochs()
	ev := &events{}
	c := localaccount.NewRevocationChecker(epochs, localaccount.WithRevocationEvents(ev.observe))
	if c.IsRevoked(ctx, "u1", base) || len(ev.kinds()) != 0 {
		t.Fatal("没有纪元: 不算吊销, 不发事件")
	}
	mustAdvance(t, epochs, "u1", base.Add(time.Second))
	if !c.IsRevoked(ctx, "u1", base) || c.IsRevoked(ctx, "u1", base.Add(time.Second)) || c.IsRevoked(ctx, "u2", base) {
		t.Fatal("用户纪元: iat 早于纪元才算")
	}
	mustAdvance(t, epochs, "", base.Add(time.Hour))
	if !c.IsRevoked(ctx, "u2", base.Add(time.Minute)) {
		t.Fatal("全站纪元对所有人生效")
	}
	if !c.IsRevoked(ctx, "", base.Add(2*time.Hour)) {
		t.Fatal("没有用户的令牌一律算吊销")
	}
	broken := localaccount.NewRevocationChecker(brokenEpochs{}, localaccount.WithRevocationEvents(ev.observe))
	if broken.IsRevoked(ctx, "u1", base) {
		t.Fatal("查不了: 放行")
	}
	if !ev.has(audit.SessionRevocationCheckUnavailable) {
		t.Fatal("查不了: 要发降级事件")
	}
	ev.reset()
	localaccount.NewRevocationChecker(nil, localaccount.WithRevocationEvents(ev.observe)).IsRevoked(ctx, "u1", base)
	if !ev.has(audit.SessionRevocationCheckUnavailable) {
		t.Fatal("没接纪元: 每次判定发降级事件")
	}
	ev.reset()
	localaccount.NewRevocationChecker(nil, localaccount.WithRevocationEvents(ev.observe), localaccount.WithSessionsCheckedPerRequest()).IsRevoked(ctx, "u1", base)
	if len(ev.kinds()) != 0 {
		t.Fatal("每次请求都核对会话的应用: 没接纪元不算降级")
	}
	// 超时: 不重试, 放行
	slow := localaccount.NewRevocationChecker(slowEpochs{}, localaccount.WithRevocationTimeout(10*time.Millisecond))
	start := time.Now()
	if slow.IsRevoked(ctx, "u1", base) || time.Since(start) > time.Second {
		t.Fatal("读纪元超时: 应很快放行")
	}
}

func mustAdvance(t *testing.T, e localaccount.EpochStore, key string, at time.Time) {
	t.Helper()
	if err := e.AdvanceEpoch(context.Background(), key, at); err != nil {
		t.Fatal(err)
	}
}

type brokenEpochs struct{}

func (brokenEpochs) LoadEpoch(context.Context, string) (time.Time, bool, error) {
	return time.Time{}, false, errStoreDown
}
func (brokenEpochs) AdvanceEpoch(context.Context, string, time.Time) error { return errStoreDown }
func (brokenEpochs) PurgeEpochs(context.Context, time.Time) (int64, error) { return 0, errStoreDown }

type slowEpochs struct{ brokenEpochs }

func (slowEpochs) LoadEpoch(ctx context.Context, _ string) (time.Time, bool, error) {
	<-ctx.Done()
	return time.Time{}, false, ctx.Err()
}

// Config.SessionsCheckedPerRequest 经 Accounts.RevocationChecker 生效: 没接纪元时不算降级。
func TestAccounts_RevocationChecker_用模块的配置(t *testing.T) {
	ctx := context.Background()
	for _, checked := range []bool{false, true} {
		h := newHarness(t, func(c *localaccount.Config) { c.Epochs, c.SessionsCheckedPerRequest = nil, checked })
		h.a.RevocationChecker().IsRevoked(ctx, "u1", h.clk.now())
		if got := h.ev.has(audit.SessionRevocationCheckUnavailable); got == checked {
			t.Errorf("SessionsCheckedPerRequest=%v: 降级事件 %v", checked, got)
		}
	}
}
