package localaccounttest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
)

// 更多的阳性对照: 应用自己写存储时容易写错、写错了会出安全问题的那些。每个只坏一条规则。

const pause = 2 * time.Millisecond // 读与写之间让别的协程都读到同一个旧值

// --- 码

// staleReturn 自增是原子的, 交回的却是「之前读到的值 + 1」。
type staleReturn struct{ *memstore.Codes }

func (s staleReturn) BumpCodeAttempts(ctx context.Context, id string) (int, error) {
	rec, _, _, _ := s.FindPendingCode(ctx, reg, "a")
	time.Sleep(pause)
	_, err := s.Codes.BumpCodeAttempts(ctx, id)
	return rec.Attempts + 1, err
}

// carriedAttempts 重发时沿用旧的次数。
type carriedAttempts struct{ *memstore.Codes }

func (s carriedAttempts) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	old, _, _, _ := s.FindPendingCode(ctx, rec.Purpose, rec.Subject)
	id, err := s.Codes.IssueCode(ctx, rec, hash)
	for range old.Attempts {
		_, _ = s.Codes.BumpCodeAttempts(ctx, id)
	}
	return id, err
}

// oldIDWorks 按主体而不是按编号消费: 旧编号能把新码用掉。
type oldIDWorks struct{ *memstore.Codes }

func (s oldIDWorks) ConsumeCode(ctx context.Context, _ string, at time.Time) (bool, error) {
	rec, _, _, _ := s.FindPendingCode(ctx, reg, "a")
	return s.Codes.ConsumeCode(ctx, rec.ID, at)
}

// rewrittenSubjects 主体交到存储时被改写过 (或被拒): PostgreSQL 的文字列遇 NUL 报错, 按 C 字符串处理的在 NUL 处截断,
// 不分大小写的排序规则等于先折叠。
type rewrittenSubjects struct {
	*memstore.Codes
	column func(subject string) (string, error)
}

func (s rewrittenSubjects) IssueCode(ctx context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	stored, err := s.column(rec.Subject)
	if err != nil {
		return "", err
	}
	rec.Subject = stored
	return s.Codes.IssueCode(ctx, rec, hash)
}

func (s rewrittenSubjects) FindPendingCode(ctx context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	stored, err := s.column(subject)
	if err != nil {
		return localaccount.CodeRecord{}, nil, false, err
	}
	rec, hash, found, err := s.Codes.FindPendingCode(ctx, purpose, stored)
	rec.Subject = subject // 交回的是查询用的那个: 只有取到的是不是同一条能判出来
	return rec, hash, found, err
}

func (s rewrittenSubjects) DeleteCodesBySubject(ctx context.Context, subject string) (int64, error) {
	stored, err := s.column(subject)
	if err != nil {
		return 0, err
	}
	return s.Codes.DeleteCodesBySubject(ctx, stored)
}

func TestCodes_阳性对照_主体按字节(t *testing.T) {
	good := func(*Clock) localaccount.CodeStore { return memstore.NewCodes() }
	broken := func(column func(string) (string, error)) func(*Clock) localaccount.CodeStore {
		return func(*Clock) localaccount.CodeStore { return rewrittenSubjects{memstore.NewCodes(), column} }
	}
	expectRed(t, codeCases, subjectWithNUL, broken(func(s string) (string, error) {
		if strings.Contains(s, "\x00") {
			return "", errors.New("invalid byte sequence: 0x00")
		}
		return s, nil
	}), good)
	expectRed(t, codeCases, subjectWithNUL, broken(func(s string) (string, error) { s, _, _ = strings.Cut(s, "\x00"); return s, nil }), good)
	expectRed(t, codeCases, subjectCase, broken(func(s string) (string, error) { return strings.ToLower(s), nil }), good)
}

func TestCodes_阳性对照_并发与重发(t *testing.T) {
	good := func(*Clock) localaccount.CodeStore { return memstore.NewCodes() }
	const reissue = "重发之后次数从 0 起, 旧编号作废: 计次是 0、消费不了, 也动不到新的那条"
	expectRed(t, codeCases, "BumpAttempts 并发时每次返回自己那一次的值 (1..n 的排列)",
		func(*Clock) localaccount.CodeStore { return staleReturn{memstore.NewCodes()} }, good)
	expectRed(t, codeCases, reissue, func(*Clock) localaccount.CodeStore { return carriedAttempts{memstore.NewCodes()} }, good)
	expectRed(t, codeCases, reissue, func(*Clock) localaccount.CodeStore { return oldIDWorks{memstore.NewCodes()} }, good)
}

// --- 纪元

// flooredEpochs 不足一秒的往早里截。
type flooredEpochs struct{ *memstore.Epochs }

func (s flooredEpochs) AdvanceEpoch(ctx context.Context, key string, e time.Time) error {
	return s.Epochs.AdvanceEpoch(ctx, key, e.Truncate(time.Second))
}

// racyEpochs 先读出来比一比, 再无条件地写。
type racyEpochs struct {
	*memstore.Counters // 借它的锁: 每个键一个计数当存储, 起点那一列当纪元
	localaccount.EpochStore
}

func (s racyEpochs) LoadEpoch(ctx context.Context, key string) (time.Time, bool, error) {
	st, err := s.PeekCounter(ctx, acct, key)
	return st.DecayFrom, st.Count > 0, err
}

func (s racyEpochs) AdvanceEpoch(ctx context.Context, key string, e time.Time) error {
	if cur, found, _ := s.LoadEpoch(ctx, key); found && !e.After(cur) {
		return nil
	}
	time.Sleep(pause)
	_, err := s.BumpCounter(ctx, acct, key, e, noDecay) // 不衰减的计数把时刻改成这一次的
	return err
}

func TestEpochs_阳性对照_取整与并发(t *testing.T) {
	good := func(*Clock) localaccount.EpochStore { return memstore.NewEpochs() }
	expectRed(t, epochCases, "不足一秒的纪元不往早里截", func(*Clock) localaccount.EpochStore { return flooredEpochs{memstore.NewEpochs()} }, good)
	expectRed(t, epochCases, "并发推进之后是最晚的那个", func(*Clock) localaccount.EpochStore { return racyEpochs{Counters: memstore.NewCounters()} }, good)
}

// --- 流程状态

// textFlows 值按文字存。
type textFlows struct{ *memstore.Flows }

func (s textFlows) PutFlow(ctx context.Context, key string, v []byte, ttl time.Duration) error {
	return s.Flows.PutFlow(ctx, key, []byte(strings.ToValidUTF8(string(v), "?")), ttl)
}

func TestFlows_阳性对照_按文字存(t *testing.T) {
	expectRed(t, flowCases, "值逐字节存取 (不是文字); 空值取得到",
		func(c *Clock) localaccount.FlowStore { return textFlows{memstore.NewFlows(memstore.WithClock(c.Now))} },
		func(c *Clock) localaccount.FlowStore { return memstore.NewFlows(memstore.WithClock(c.Now)) })
}

// --- 计数

// rekeyed 键先经 key 换过再存。
type rekeyed struct {
	*memstore.Counters
	key func(string) string
}

func (s rekeyed) PeekCounter(ctx context.Context, d localaccount.CounterDimension, k string) (localaccount.CounterState, error) {
	return s.Counters.PeekCounter(ctx, d, s.key(k))
}

func (s rekeyed) BumpCounter(ctx context.Context, d localaccount.CounterDimension, k string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	return s.Counters.BumpCounter(ctx, d, s.key(k), now, decay)
}

// wrongDecay 衰减换成另一种规则。
type wrongDecay struct {
	*memstore.Counters
	bump func(ctx context.Context, s *memstore.Counters, k string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error)
}

func (s wrongDecay) BumpCounter(ctx context.Context, _ localaccount.CounterDimension, k string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error) {
	return s.bump(ctx, s.Counters, k, now, decay)
}

func TestCounters_阳性对照_键与衰减(t *testing.T) {
	good := func(*Clock) localaccount.CounterStore { return memstore.NewCounters() }
	const bytewise = "键逐字节比较: 大小写、重音、结尾空格、NUL 不同的都是不同的计数"
	for name, c := range map[string]struct {
		contract string
		key      func(string) string
	}{
		"不分大小写":  {bytewise, strings.ToLower},
		"忽略结尾空格": {bytewise, func(k string) string { return strings.TrimRight(k, " ") }},
		"长键截断":   {"最长的键 (255 字节) 不截断: 只差最后一个字节的是两个计数", func(k string) string { return k[:min(len(k), 191)] }},
	} {
		t.Run(name, func(t *testing.T) {
			expectRed(t, counterCases, c.contract, func(*Clock) localaccount.CounterStore { return rekeyed{memstore.NewCounters(), c.key} }, good)
		})
	}

	type bumpFunc = func(ctx context.Context, s *memstore.Counters, k string, now time.Time, decay localaccount.CounterDecay) (localaccount.CounterState, error)
	for name, c := range map[string]struct {
		contract string
		bump     bumpFunc
	}{
		"存储里只加不减": {"衰减: 过了几个间隔减几次, 不满一个间隔的零头留到下一次",
			func(ctx context.Context, s *memstore.Counters, k string, now time.Time, _ localaccount.CounterDecay) (localaccount.CounterState, error) {
				return s.BumpCounter(ctx, acct, k, now, noDecay)
			}},
		"不封顶": {"衰减: 到封顶为止, 过了一个间隔就开始减",
			func(ctx context.Context, s *memstore.Counters, k string, now time.Time, d localaccount.CounterDecay) (localaccount.CounterState, error) {
				d.Ceiling = 1 << 30
				return s.BumpCounter(ctx, acct, k, now, d)
			}},
		"时钟回拨时起点后退": {"衰减: 时钟回拨时不减, 起点不后退",
			func(ctx context.Context, s *memstore.Counters, k string, now time.Time, d localaccount.CounterDecay) (localaccount.CounterState, error) {
				if st, _ := s.PeekCounter(ctx, acct, k); now.Before(st.DecayFrom) {
					return s.BumpCounter(ctx, acct, k, now, noDecay)
				}
				return s.BumpCounter(ctx, acct, k, now, d)
			}},
		"不合法的衰减当成不衰减": {"衰减: 不合法的衰减报错, 不当成不衰减",
			func(ctx context.Context, s *memstore.Counters, k string, now time.Time, d localaccount.CounterDecay) (localaccount.CounterState, error) {
				if d.Validate() != nil {
					d = noDecay
				}
				return s.BumpCounter(ctx, acct, k, now, d)
			}},
	} {
		t.Run(name, func(t *testing.T) {
			expectRed(t, counterDecayCases, c.contract, func(*Clock) localaccount.CounterStore { return wrongDecay{memstore.NewCounters(), c.bump} }, good)
		})
	}
}

// --- 会话

// keepRequired 要留下的编号不存在时一条都不吊销。
type keepRequired struct{ *memstore.Sessions }

func (s keepRequired) RevokeOtherSessions(ctx context.Context, user account.UserID, keep string) (int, error) {
	list, err := s.ListUserSessions(ctx, user)
	for _, r := range list {
		if r.ID == keep {
			return s.Sessions.RevokeOtherSessions(ctx, user, keep)
		}
	}
	return 0, err
}

// roundedSessions 建立时刻四舍五入到整秒。
type roundedSessions struct{ *memstore.Sessions }

func (s roundedSessions) CreateSession(ctx context.Context, rec localaccount.SessionRecord, h localaccount.RefreshHashes) (localaccount.SessionRecord, error) {
	rec.CreatedAt = rec.CreatedAt.Round(time.Second)
	return s.Sessions.CreateSession(ctx, rec, h)
}

// outcomes 轮换的结果改写成另一种。
type outcomes struct {
	*memstore.Sessions
	from, to localaccount.RotateOutcome
}

func (s outcomes) RotateSession(ctx context.Context, o, n localaccount.RefreshHashes, exp, at time.Time, d localaccount.Device) (localaccount.SessionRecord, localaccount.RotateOutcome, error) {
	rec, out, err := s.Sessions.RotateSession(ctx, o, n, exp, at, d)
	if out == s.from {
		out = s.to
	}
	return rec, out, err
}

// forgetfulElevate 提升时没把旧哈希挪进「上一个」(再发一次的办法换令牌: 上一个哈希不动)。
type forgetfulElevate struct{ *memstore.Sessions }

func (s forgetfulElevate) ElevateSession(ctx context.Context, user account.UserID, old []byte, next localaccount.RefreshHashes, m []localaccount.MethodKind, l localaccount.AssuranceLevel, authAt, at time.Time) (localaccount.SessionRecord, bool, error) {
	rec, ok, err := s.Sessions.ElevateSession(ctx, user, old, localaccount.RefreshHashes{Token: refreshHash("tmp"), Family: next.Family}, m, l, authAt, at)
	if ok {
		_, _, err = s.Sessions.RotateSession(ctx, localaccount.RefreshHashes{Token: refreshHash("tmp")}, next, rec.ExpiresAt, at, rec.Device)
	}
	return rec, ok, err
}

// newcomersToo 登出所有人时把界限之后建的也吊销了。
type newcomersToo struct{ *memstore.Sessions }

func (s newcomersToo) RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error) {
	return s.Sessions.RevokeSessionsCreatedBefore(ctx, before.Add(24*time.Hour))
}

func TestSessions_阳性对照_家族与吊销(t *testing.T) {
	cases := sessionCases(func(n string) account.UserID { return account.UserID(n) })
	fresh := func(c *Clock) *memstore.Sessions { return memstore.NewSessions(memstore.WithClock(c.Now)) }
	good := func(c *Clock) localaccount.SessionStore { return fresh(c) }
	const family = "家族: 续过几次之后, 用过的每一张都认得出; 只有刚换掉的是 JustReplaced, 更早的都是 Replayed"
	for name, c := range map[string]struct {
		contract string
		broken   func(c *Clock) localaccount.SessionStore
	}{
		"留下的编号不存在时不吊销": {"RevokeOtherSessions: 要留下的编号不存在 (或已失效) 时其余照样全部吊销",
			func(c *Clock) localaccount.SessionStore { return keepRequired{fresh(c)} }},
		"建立时刻四舍五入": {"建立时刻不往晚里进位", func(c *Clock) localaccount.SessionStore { return roundedSessions{fresh(c)} }},
		"不按家族认": {family, func(c *Clock) localaccount.SessionStore {
			return outcomes{fresh(c), localaccount.RotateReplayed, localaccount.RotateUnknown}
		}},
		"更早的与刚换掉的不分": {family, func(c *Clock) localaccount.SessionStore {
			return outcomes{fresh(c), localaccount.RotateReplayed, localaccount.RotateJustReplaced}
		}},
		"失效的会话也算重放": {"会话吊销或过期之后, 当前的、刚换掉的、更早的都是 Revoked: 一张旧令牌不会反复触发重放",
			func(c *Clock) localaccount.SessionStore {
				return outcomes{fresh(c), localaccount.RotateRevoked, localaccount.RotateReplayed}
			}},
		"提升时没记下旧的": {"ElevateSession 把旧的挪进上一个: 提升之前就被偷的令牌再来仍认得出",
			func(c *Clock) localaccount.SessionStore { return forgetfulElevate{fresh(c)} }},
		"登出所有人连之后建的也吊销": {"RevokeSessionsCreatedBefore 吊销所有人建立得早于界限的, 之后建的不动, 幂等",
			func(c *Clock) localaccount.SessionStore { return newcomersToo{fresh(c)} }},
	} {
		t.Run(name, func(t *testing.T) { expectRed(t, cases, c.contract, c.broken, good) })
	}
}

// --- 标识

// neverVerified 按不分大小写找人, 忘了填 Verified。
type neverVerified struct{ *refIdentifiers }

func (e neverVerified) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	owner, found, err := e.refIdentifiers.FindByIdentifier(ctx, localaccount.Identifier{Kind: id.Kind, Value: strings.ToLower(id.Value)})
	return localaccount.IdentifierOwner{UserID: owner.UserID}, found, err
}

func TestIdentifiers_阳性对照_忘了填已验证(t *testing.T) {
	expectRed(t, identifierCases, "换一种写法找得到人时是同一个账号, 找到的都报成验证过的",
		func(*Clock) IdentifierFixture {
			r := newRefIdentifiers()
			return IdentifierFixture{Store: neverVerified{r}, Seed: r.seed}
		},
		func(*Clock) IdentifierFixture { return identifierFixtureOf(newRefIdentifiers()) })
}
