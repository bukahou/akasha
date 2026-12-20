package memstore

import (
	"context"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Epochs 内存里的吊销纪元 (单进程)。
type Epochs struct {
	mu   sync.Mutex
	m    map[string]time.Time
	opts options
}

var _ localaccount.EpochStore = (*Epochs)(nil)

// NewEpochs 构造。
func NewEpochs(opts ...Option) *Epochs { return &Epochs{m: map[string]time.Time{}, opts: build(opts)} }

func (s *Epochs) LoadEpoch(_ context.Context, key string) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	return e, ok, nil
}

func (s *Epochs) AdvanceEpoch(ctx context.Context, key string, epoch time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 不足一秒的纪元向上取整 (宁可多吊销那一秒里签发的令牌; 与 SQL、Redis 的实现相同)
	if t := sec(epoch); !t.Equal(epoch) {
		epoch = t.Add(time.Second)
	}
	cur, ok := s.m[key]
	if ok && !epoch.After(cur) {
		return nil
	}
	if !ok {
		s.makeRoom(ctx)
	}
	s.m[key] = epoch
	return nil
}

// makeRoom 满了时挤掉最早的纪元 (全站纪元不挤)。纪元没有「过期」的事实可看: 最早的那一个最可能已经挡不住
// 任何还没过期的令牌。
func (s *Epochs) makeRoom(ctx context.Context) {
	if len(s.m) < s.opts.maxEntries {
		return
	}
	var (
		victim string
		at     time.Time
		found  bool
	)
	for k, e := range s.m {
		if k == "" {
			continue
		}
		if !found || e.Before(at) || e.Equal(at) && k < victim {
			victim, at, found = k, e, true
		}
	}
	if found {
		delete(s.m, victim)
		s.opts.reportEvicted(ctx, 1, "epochs", "")
	}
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
