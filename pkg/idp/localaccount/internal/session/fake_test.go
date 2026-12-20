package session

import (
	"context"
	"errors"
	"sync"
	"time"
)

// fakeEpochs 测试用的纪元存储: 截到整秒 (与真实存储同精度: 亚秒精度的替身会掩盖「同一秒」这类缺陷)、只前进。
type fakeEpochs struct {
	mu     sync.Mutex
	epochs map[string]time.Time
	fail   bool
}

func newFakeEpochs() *fakeEpochs { return &fakeEpochs{epochs: map[string]time.Time{}} }

var errFake = errors.New("纪元存储不可用")

func (m *fakeEpochs) LoadEpoch(_ context.Context, key string) (time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return time.Time{}, false, errFake
	}
	e, ok := m.epochs[key]
	return e, ok, nil
}

func (m *fakeEpochs) AdvanceEpoch(_ context.Context, key string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errFake
	}
	at = at.Truncate(time.Second)
	if cur, ok := m.epochs[key]; ok && !at.After(cur) {
		return nil
	}
	m.epochs[key] = at
	return nil
}
