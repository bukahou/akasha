package attempts

import (
	"context"
	"errors"
	"sync"
	"time"
)

type fakeKey struct {
	dim Dimension
	key string
}

// fakeStore 测试用的计数存储 (时间截到整秒, 与真实存储同精度)。
type fakeStore struct {
	mu   sync.Mutex
	m    map[fakeKey]State
	fail map[Dimension]bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{m: map[fakeKey]State{}, fail: map[Dimension]bool{}}
}

var errFake = errors.New("计数存储不可用")

func (s *fakeStore) PeekCounter(_ context.Context, dim Dimension, key string) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail[dim] {
		return State{}, errFake
	}
	return s.m[fakeKey{dim, key}], nil
}

func (s *fakeStore) BumpCounter(_ context.Context, dim Dimension, key string, now time.Time, decay Decay) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail[dim] {
		return State{}, errFake
	}
	st := decay.Bump(s.m[fakeKey{dim, key}], now)
	s.m[fakeKey{dim, key}] = st
	return st, nil
}

func (s *fakeStore) ResetCounter(_ context.Context, dim Dimension, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail[dim] {
		return errFake
	}
	delete(s.m, fakeKey{dim, key})
	return nil
}
