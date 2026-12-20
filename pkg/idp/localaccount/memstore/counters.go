package memstore

import (
	"context"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Counters 内存里的失败计数与限量计数。
type Counters struct {
	mu sync.Mutex
	m  map[counterKey]localaccount.CounterState
}

type counterKey struct {
	dim localaccount.CounterDimension
	key string
}

var _ localaccount.CounterStore = (*Counters)(nil)

// NewCounters 构造。
func NewCounters() *Counters { return &Counters{m: map[counterKey]localaccount.CounterState{}} }

func (s *Counters) PeekCounter(_ context.Context, dim localaccount.CounterDimension, key string) (localaccount.CounterState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[counterKey{dim, key}], nil
}

func (s *Counters) BumpCounter(_ context.Context, dim localaccount.CounterDimension, key string, now time.Time) (localaccount.CounterState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now = sec(now)
	k := counterKey{dim, key}
	st := s.m[k]
	if st.Count == 0 {
		st.FirstFailAt = now
	}
	st.Count++
	st.LastFailAt = now
	s.m[k] = st
	return st, nil
}

func (s *Counters) ResetCounter(_ context.Context, dim localaccount.CounterDimension, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, counterKey{dim, key})
	return nil
}

func (s *Counters) PurgeCounters(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, st := range s.m {
		if st.LastFailAt.Before(before) {
			delete(s.m, k)
			n++
		}
	}
	return n, nil
}
