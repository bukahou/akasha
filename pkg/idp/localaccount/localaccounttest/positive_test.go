package localaccounttest

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

// 阳性对照: 每个「故意做错」的实现只坏一条规则, 对应的那条契约必须判红 —— 否则契约是摆设。
// 同时确认正确的内存实现在同一条契约上是绿的 (对照的另一侧)。

func expectRed[S any](t *testing.T, cases []storeCase[S], name string, broken, good func(*Clock) S) {
	t.Helper()
	c := find(cases, name)
	clock := NewClock()
	if err := c.run(context.Background(), broken(clock), clock); err == nil {
		t.Errorf("契约 %q 没能判出故意做错的实现", name)
	}
	clock = NewClock()
	if err := c.run(context.Background(), good(clock), clock); err != nil {
		t.Errorf("契约 %q 在正确的实现上也红了: %v", name, err)
	}
}

// racyCounters 读-改-写的计数 (中间让出调度, 放大竞态)。
type racyCounters struct {
	*memstore.Counters
	mu sync.Mutex
	m  map[string]localaccount.CounterState
}

func (r *racyCounters) BumpCounter(_ context.Context, _ localaccount.CounterDimension, key string, now time.Time, _ localaccount.CounterDecay) (localaccount.CounterState, error) {
	r.mu.Lock()
	st := r.m[key]
	r.mu.Unlock()
	runtime.Gosched()
	st.Count++
	st.DecayFrom = now
	r.mu.Lock()
	r.m[key] = st
	r.mu.Unlock()
	return st, nil
}

func (r *racyCounters) PeekCounter(_ context.Context, _ localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[key], nil
}

// mergedDims 不区分维度的计数 (把维度丢了)。
type mergedDims struct{ *memstore.Counters }

func (m mergedDims) PeekCounter(ctx context.Context, _ localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	return m.Counters.PeekCounter(ctx, counterAny, key)
}
func (m mergedDims) BumpCounter(ctx context.Context, _ localaccount.CounterDimension, key string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	return m.Counters.BumpCounter(ctx, counterAny, key, now, decay)
}
func (m mergedDims) ResetCounter(ctx context.Context, _ localaccount.CounterDimension, key string) error {
	return m.Counters.ResetCounter(ctx, counterAny, key)
}

// counterAny 对照实现里把所有维度并成的那一维。
const counterAny = localaccount.CounterLoginAccount

func TestCounters_阳性对照(t *testing.T) {
	good := func(*Clock) localaccount.CounterStore { return memstore.NewCounters() }
	expectRed(t, counterCases, "并发 Bump 不丢计数, 且每次返回自己那一次的值 (1..n 的排列)",
		func(*Clock) localaccount.CounterStore {
			return &racyCounters{Counters: memstore.NewCounters(), m: map[string]localaccount.CounterState{}}
		}, good)
	expectRed(t, counterCases, "键之间、维度之间互不影响",
		func(*Clock) localaccount.CounterStore { return mergedDims{memstore.NewCounters()} }, good)
}

// manyCodes 重发不作废旧码 (一人多码)。
type manyCodes struct {
	*memstore.Codes
	extra map[string][]byte
}

func (m *manyCodes) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	if _, h, found, _ := m.Codes.FindPendingCode(ctx, rec.Purpose, rec.Subject); found {
		m.extra[rec.Purpose+rec.Subject] = h // 「旧的那条还在」
	}
	return m.Codes.IssueCode(ctx, rec, hash)
}

func (m *manyCodes) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	rec, h, found, err := m.Codes.FindPendingCode(ctx, purpose, subject)
	if old, ok := m.extra[purpose+subject]; ok {
		return rec, old, found, err // 先找到的是旧行
	}
	return rec, h, found, err
}

// reusableCodes 消费不是一次性的。
type reusableCodes struct{ *memstore.Codes }

func (reusableCodes) ConsumeCode(context.Context, string, time.Time) (bool, error) { return true, nil }

// lossyCodes 附带数据没有原样存进去 (列宽 255 截断、去掉首尾空白)。
type lossyCodes struct {
	*memstore.Codes
	lose func(string) string
}

func (l lossyCodes) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	rec.Payload = l.lose(rec.Payload)
	return l.Codes.IssueCode(ctx, rec, hash)
}

func TestCodes_阳性对照(t *testing.T) {
	good := func(*Clock) localaccount.CodeStore { return memstore.NewCodes() }
	for _, lose := range []func(string) string{func(s string) string { return s[:min(len(s), 255)] }, strings.TrimSpace} {
		expectRed(t, codeCases, "附带数据原样存取: 最长 305 字节, 不截断、不去空白",
			func(*Clock) localaccount.CodeStore { return lossyCodes{memstore.NewCodes(), lose} }, good)
	}
	expectRed(t, codeCases, "一人一码: 同 (主体, 用途) 再 Issue 作废旧行",
		func(*Clock) localaccount.CodeStore {
			return &manyCodes{Codes: memstore.NewCodes(), extra: map[string][]byte{}}
		}, good)
	expectRed(t, codeCases, "Consume 一次性; 之后 FindPending 不再命中",
		func(*Clock) localaccount.CodeStore { return reusableCodes{memstore.NewCodes()} }, good)
}

// stickyFlows 取出不删除。
type stickyFlows struct{ *memstore.Flows }

func (s stickyFlows) TakeFlow(ctx context.Context, key string) ([]byte, bool, error) {
	v, found, err := s.Flows.TakeFlow(ctx, key)
	if found {
		if perr := s.Flows.PutFlow(ctx, key, v, time.Hour); perr != nil {
			return nil, false, perr
		}
	}
	return v, found, err
}

func TestFlows_阳性对照(t *testing.T) {
	expectRed(t, flowCases, "Take 取出并删除: 只能取一次",
		func(c *Clock) localaccount.FlowStore {
			return stickyFlows{memstore.NewFlows(memstore.WithClock(c.Now))}
		},
		func(c *Clock) localaccount.FlowStore { return memstore.NewFlows(memstore.WithClock(c.Now)) })
}

// replayAsRevoked 把刚换掉的那一张报成已登出 (不区分两者)。
type replayAsRevoked struct{ *memstore.Sessions }

func (r replayAsRevoked) RotateSession(ctx context.Context, o, n localaccount.RefreshHashes, exp, at time.Time, d localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	rec, out, err := r.Sessions.RotateSession(ctx, o, n, exp, at, d)
	if out == localaccount.RotateJustReplaced {
		out = localaccount.RotateRevoked
	}
	return rec, out, err
}

// idorSessions 按编号吊销时不核对用户。
type idorSessions struct{ *memstore.Sessions }

func (s idorSessions) RevokeSession(ctx context.Context, _ account.UserID, id string) (bool, error) {
	list, err := s.Sessions.ListUserSessions(ctx, "u1")
	if err != nil {
		return false, err
	}
	for _, r := range list {
		if r.ID == id {
			return s.Sessions.RevokeSession(ctx, r.UserID, id)
		}
	}
	return false, nil
}

// rotateIgnoresExpiry 查的时候看过期、轮换时不看 (内层的时钟停在 Base, 外层的 FindSessionByHash 按注入的时钟判过期)。
type rotateIgnoresExpiry struct {
	*memstore.Sessions
	now func() time.Time
}

func (s rotateIgnoresExpiry) FindSessionByHash(ctx context.Context, hash []byte) (localaccount.SessionRecord, bool, error) {
	rec, ok, err := s.Sessions.FindSessionByHash(ctx, hash)
	if ok && !s.now().Before(rec.ExpiresAt) {
		return localaccount.SessionRecord{}, false, nil
	}
	return rec, ok, err
}

// revokeNotDelete 注销时只吊销不删 (行留着)。
type revokeNotDelete struct{ *memstore.Sessions }

func (s revokeNotDelete) DeleteUserSessions(ctx context.Context, userID account.UserID) (int, error) {
	n, err := s.Sessions.RevokeUserSessions(ctx, userID)
	return n + 1, err
}

func TestSessions_阳性对照(t *testing.T) {
	cases := sessionCases(func(n string) account.UserID { return account.UserID(n) })
	good := func(c *Clock) localaccount.SessionStore { return memstore.NewSessions(memstore.WithClock(c.Now)) }
	expectRed(t, cases, "DeleteUserSessions 删掉这个用户的全部行 (含已吊销的, 之后连重放也认不出), 不碰别人, 幂等",
		func(c *Clock) localaccount.SessionStore {
			return revokeNotDelete{memstore.NewSessions(memstore.WithClock(c.Now))}
		}, good)
	expectRed(t, cases, "过期 (没吊销) 的会话不轮换、不再发、不提升: Rotate 为 Revoked",
		func(c *Clock) localaccount.SessionStore {
			return rotateIgnoresExpiry{Sessions: memstore.NewSessions(memstore.WithClock(func() time.Time { return Base })), now: c.Now}
		}, good)
	expectRed(t, cases, "Rotate 用上一个哈希 = 刚换掉的那一张, 带出 UserID 与上一次轮换的时刻",
		func(c *Clock) localaccount.SessionStore {
			return replayAsRevoked{memstore.NewSessions(memstore.WithClock(c.Now))}
		}, good)
	expectRed(t, cases, "按编号吊销必须同时匹配用户 (防越权)",
		func(c *Clock) localaccount.SessionStore {
			return idorSessions{memstore.NewSessions(memstore.WithClock(c.Now))}
		}, good)
}

// backwardEpochs 纪元可以往回拨。
type backwardEpochs struct {
	*memstore.Epochs
	m map[string]time.Time
}

func (b *backwardEpochs) AdvanceEpoch(_ context.Context, key string, e time.Time) error {
	b.m[key] = e
	return nil
}

func (b *backwardEpochs) LoadEpoch(_ context.Context, key string) (time.Time, bool, error) {
	e, ok := b.m[key]
	return e, ok, nil
}

func TestEpochs_阳性对照(t *testing.T) {
	expectRed(t, epochCases, "只前进不后退",
		func(*Clock) localaccount.EpochStore {
			return &backwardEpochs{Epochs: memstore.NewEpochs(), m: map[string]time.Time{}}
		},
		func(*Clock) localaccount.EpochStore { return memstore.NewEpochs() })
}
