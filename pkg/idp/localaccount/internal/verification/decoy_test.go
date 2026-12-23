package verification

import (
	"context"
	"errors"
	"testing"
	"time"
)

// 占位的行: 没有码时替它计次的那一行。

func decoyCodes(t *testing.T, st Store) *Codes {
	t.Helper()
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	c, err := NewCodes(Options{Store: st, Current: []byte("0123456789abcdef"), TTL: time.Minute, MaxAttempts: 5, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// tracedStore 记下各条语句的次序。
type tracedStore struct {
	*fakeStore
	calls []string
}

func (s *tracedStore) IssueCode(ctx context.Context, rec Record, hash []byte) (string, error) {
	s.calls = append(s.calls, "issue")
	// 与各个后端相同: 一个 (用途, 主体) 只留一行, 旧编号就此查无此码
	for id, r := range s.rows {
		if r.rec.Purpose == rec.Purpose && r.rec.Subject == rec.Subject {
			delete(s.rows, id)
		}
	}
	return s.fakeStore.IssueCode(ctx, rec, hash)
}

func (s *tracedStore) BumpCodeAttempts(ctx context.Context, id string) (int, error) {
	n, err := s.fakeStore.BumpCodeAttempts(ctx, id)
	if n > 0 {
		s.calls = append(s.calls, "bump")
	} else {
		s.calls = append(s.calls, "miss")
	}
	return n, err
}

func (s *tracedStore) take() []string { out := s.calls; s.calls = nil; return out }

func verifyMissing(t *testing.T, c *Codes) {
	t.Helper()
	if _, err := c.Verify(context.Background(), "recover_password", "nobody", "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatal(err)
	}
}

// 占位的行被清理掉之后再来: 重新写一行, 之后照旧每次一条计次的语句。
func TestDecoy_被清理之后重新写(t *testing.T) {
	st := &tracedStore{fakeStore: newFakeStore()}
	c := decoyCodes(t, st)
	want := func(step string, calls ...string) {
		t.Helper()
		verifyMissing(t, c)
		if got := st.take(); len(got) != len(calls) || got[0] != calls[0] || got[len(got)-1] != calls[len(calls)-1] {
			t.Fatalf("%s: 得到 %v, 期望 %v", step, got, calls)
		}
	}
	want("头一次", "issue")
	want("第二次", "bump")
	clear(st.rows)
	want("被清理之后", "miss", "issue")
	want("重新写过之后", "bump")
}

// 两个进程各用各的占位行: 共用的话一方重写就作废另一方的, 往返时多时少。
func TestDecoy_两个进程互不作废(t *testing.T) {
	st := &tracedStore{fakeStore: newFakeStore()}
	a, b := decoyCodes(t, st), decoyCodes(t, st)
	verifyMissing(t, a)
	verifyMissing(t, b)
	st.take()
	for range 3 {
		verifyMissing(t, a)
		verifyMissing(t, b)
	}
	for _, call := range st.take() {
		if call != "bump" {
			t.Fatalf("占位行被另一个进程作废了: %s", call)
		}
	}
}
