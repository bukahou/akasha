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
	mu  sync.Mutex
	m   map[string]flowEntry
	now func() time.Time
}

type flowEntry struct {
	value     []byte
	expiresAt time.Time
}

var _ localaccount.FlowStore = (*Flows)(nil)

// NewFlows 构造。
func NewFlows(opts ...Option) *Flows {
	o := build(opts)
	return &Flows{m: map[string]flowEntry{}, now: o.now}
}

func (s *Flows) PutFlow(_ context.Context, key string, value []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = flowEntry{value: slices.Clone(value), expiresAt: s.now().Add(ttl)}
	return nil
}

func (s *Flows) TakeFlow(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	delete(s.m, key)
	if !ok || !s.now().Before(e.expiresAt) {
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
