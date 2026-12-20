package verification

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"time"
)

// fakeStore 测试用的码存储 (时间截到整秒, 与真实存储同精度)。
type fakeStore struct {
	mu       sync.Mutex
	rows     map[string]*fakeRow
	seq      int
	failBump bool
}

type fakeRow struct {
	rec      Record
	hash     []byte
	consumed bool
}

func newFakeStore() *fakeStore { return &fakeStore{rows: map[string]*fakeRow{}} }

func (s *fakeStore) IssueCode(_ context.Context, rec Record, hash []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if !r.consumed && r.rec.Purpose == rec.Purpose && r.rec.Subject == rec.Subject {
			r.consumed = true
		}
	}
	s.seq++
	rec.ID = "c" + strconv.Itoa(s.seq)
	rec.ExpiresAt = rec.ExpiresAt.Truncate(time.Second)
	s.rows[rec.ID] = &fakeRow{rec: rec, hash: append([]byte(nil), hash...)}
	return rec.ID, nil
}

func (s *fakeStore) FindPendingCode(_ context.Context, purpose, subject string) (Record, []byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if !r.consumed && r.rec.Purpose == purpose && r.rec.Subject == subject {
			return r.rec, r.hash, true, nil
		}
	}
	return Record{}, nil, false, nil
}

func (s *fakeStore) BumpCodeAttempts(_ context.Context, id string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failBump {
		return 0, errors.New("存储不可用")
	}
	r, ok := s.rows[id]
	if !ok {
		return 0, nil
	}
	r.rec.Attempts++
	return r.rec.Attempts, nil
}

func (s *fakeStore) ConsumeCode(_ context.Context, id string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[id]
	if !ok || r.consumed {
		return false, nil
	}
	r.consumed = true
	return true, nil
}

// fakeFailures 测试用的累计失败计数 (时间截到整秒)。
type fakeFailures struct {
	mu   sync.Mutex
	m    map[string]fakeFailure
	fail bool
}

type fakeFailure struct {
	n       int
	firstAt time.Time
}

func newFakeFailures() *fakeFailures { return &fakeFailures{m: map[string]fakeFailure{}} }

func (f *fakeFailures) PeekFailures(_ context.Context, key string) (int, time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return 0, time.Time{}, errors.New("计数存储不可用")
	}
	v := f.m[key]
	return v.n, v.firstAt, nil
}

func (f *fakeFailures) BumpFailures(_ context.Context, key string, now time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return 0, errors.New("计数存储不可用")
	}
	v := f.m[key]
	if v.n == 0 {
		v.firstAt = now.Truncate(time.Second)
	}
	v.n++
	f.m[key] = v
	return v.n, nil
}

func (f *fakeFailures) ResetFailures(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("计数存储不可用")
	}
	delete(f.m, key)
	return nil
}
