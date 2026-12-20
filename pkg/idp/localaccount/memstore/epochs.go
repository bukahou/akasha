package memstore

import (
	"context"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Epochs 内存里的吊销纪元 (单进程)。
type Epochs struct {
	mu sync.Mutex
	m  map[string]time.Time
}

var _ localaccount.EpochStore = (*Epochs)(nil)

// NewEpochs 构造。
func NewEpochs() *Epochs { return &Epochs{m: map[string]time.Time{}} }

func (s *Epochs) LoadEpoch(_ context.Context, key string) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	return e, ok, nil
}

func (s *Epochs) AdvanceEpoch(_ context.Context, key string, epoch time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	epoch = sec(epoch)
	if cur, ok := s.m[key]; ok && !epoch.After(cur) {
		return nil
	}
	s.m[key] = epoch
	return nil
}

func (s *Epochs) PurgeEpochs(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for k, e := range s.m {
		if e.Before(before) {
			delete(s.m, k)
			n++
		}
	}
	return n, nil
}
