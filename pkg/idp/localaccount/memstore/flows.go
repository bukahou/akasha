package memstore

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Flows 内存里的流程状态。
type Flows struct {
	mu   sync.Mutex
	m    map[string]flowEntry
	opts options
}

type flowEntry struct {
	value     []byte
	expiresAt time.Time
}

var _ localaccount.FlowStore = (*Flows)(nil)

// NewFlows 构造。
func NewFlows(opts ...Option) *Flows {
	return &Flows{m: map[string]flowEntry{}, opts: build(opts)}
}

func (s *Flows) PutFlow(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; !ok {
		s.makeRoom(ctx)
	}
	s.m[key] = flowEntry{value: slices.Clone(value), expiresAt: s.opts.now().Add(ttl)}
	return nil
}

// makeRoom 满了时腾出一个位置: 先清已过期的, 还满就挤最早过期的。
func (s *Flows) makeRoom(ctx context.Context) {
	if len(s.m) < s.opts.maxEntries {
		return
	}
	now := s.opts.now()
	evicted := 0
	for k, e := range s.m {
		if !now.Before(e.expiresAt) {
			delete(s.m, k)
			evicted++
		}
	}
	if len(s.m) >= s.opts.maxEntries {
		var (
			victim string
			at     time.Time
			found  bool
		)
		for k, e := range s.m {
			if !found || e.expiresAt.Before(at) || e.expiresAt.Equal(at) && k < victim {
				victim, at, found = k, e.expiresAt, true
			}
		}
		delete(s.m, victim)
		evicted++
	}
	s.opts.reportEvicted(ctx, evicted, "flows", "")
}

func (s *Flows) TakeFlow(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	delete(s.m, key)
	if !ok || !s.opts.now().Before(e.expiresAt) {
		return nil, false, nil
	}
	return e.value, true, nil
}

func (s *Flows) PurgeFlows(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, e := range s.m {
		if e.expiresAt.Before(before) {
			delete(s.m, k)
			n++
		}
	}
	return n, nil
}
