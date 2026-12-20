package memstore

import (
	"context"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Counters 内存里的失败计数与限量计数。条目上限按维度各自一份 (见包说明)。
type Counters struct {
	mu   sync.Mutex
	m    map[localaccount.CounterDimension]map[string]localaccount.CounterState
	opts options
}

var _ localaccount.CounterStore = (*Counters)(nil)

// NewCounters 构造。
func NewCounters(opts ...Option) *Counters {
	return &Counters{m: map[localaccount.CounterDimension]map[string]localaccount.CounterState{}, opts: build(opts)}
}

func (s *Counters) PeekCounter(_ context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[dim][key], nil
}

func (s *Counters) BumpCounter(ctx context.Context, dim localaccount.CounterDimension, key string, now time.Time) (localaccount.CounterState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now = sec(now)
	m := s.m[dim]
	if m == nil {
		m = map[string]localaccount.CounterState{}
		s.m[dim] = m
	}
	st, ok := m[key]
	if !ok {
		s.makeRoom(ctx, dim, m)
	}
	if st.Count == 0 {
		st.FirstFailAt = now
	}
	st.Count++
	st.LastFailAt = now
	m[key] = st
	return st, nil
}

// makeRoom 这一维满了时腾出一个位置: 先清已衰减完的, 还满就挤一条 (没被锁的里最早失败的; 都锁着时最早解锁的)。
func (s *Counters) makeRoom(ctx context.Context, dim localaccount.CounterDimension, m map[string]localaccount.CounterState) {
	if len(m) < s.opts.maxEntries {
		return
	}
	now := s.opts.now()
	evicted := 0
	for k, st := range m {
		if s.opts.rules.Hold(dim, st, now).Spent {
			delete(m, k)
			evicted++
		}
	}
	if len(m) >= s.opts.maxEntries {
		if k, ok := s.victim(dim, m, now); ok {
			delete(m, k)
			evicted++
		}
	}
	s.opts.reportEvicted(ctx, evicted, "counters", dim)
}

// victim 要挤掉的那一条: 没被锁的优先 (其中最早失败的), 都锁着时挑最早解锁的。
func (s *Counters) victim(dim localaccount.CounterDimension, m map[string]localaccount.CounterState, now time.Time) (string, bool) {
	var (
		best       string
		bestLocked bool
		bestAt     time.Time
		found      bool
	)
	for k, st := range m {
		h := s.opts.rules.Hold(dim, st, now)
		locked := !h.LockedUntil.IsZero()
		at := st.LastFailAt
		if locked {
			at = h.LockedUntil
		}
		better := !found ||
			(bestLocked && !locked) ||
			(bestLocked == locked && (at.Before(bestAt) || at.Equal(bestAt) && k < best))
		if better {
			best, bestLocked, bestAt, found = k, locked, at, true
		}
	}
	return best, found
}

func (s *Counters) ResetCounter(_ context.Context, dim localaccount.CounterDimension, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m[dim], key)
	return nil
}

func (s *Counters) PurgeCounters(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, m := range s.m {
		for k, st := range m {
			if st.LastFailAt.Before(before) {
				delete(m, k)
				n++
			}
		}
	}
	return n, nil
}
