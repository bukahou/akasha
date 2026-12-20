package memstore

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Codes 内存里的验证码与设定码。设定码有效期长: 进程重启就全部失效, 经常发布的应用不要放这里。
type Codes struct {
	mu   sync.Mutex
	rows map[string]*codeRow
	seq  int
}

type codeRow struct {
	rec      localaccount.CodeRecord
	hash     []byte
	consumed bool
}

var _ localaccount.CodeStore = (*Codes)(nil)

// NewCodes 构造。
func NewCodes() *Codes { return &Codes{rows: map[string]*codeRow{}} }

func (s *Codes) IssueCode(_ context.Context, rec localaccount.CodeRecord, hash []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if !r.consumed && r.rec.Purpose == rec.Purpose && r.rec.Subject == rec.Subject {
			r.consumed = true
		}
	}
	s.seq++
	rec.ID = "c" + strconv.Itoa(s.seq)
	rec.Attempts = 0
	rec.ExpiresAt = sec(rec.ExpiresAt)
	s.rows[rec.ID] = &codeRow{rec: rec, hash: slices.Clone(hash)}
	return rec.ID, nil
}

func (s *Codes) FindPendingCode(_ context.Context, purpose, subject string) (localaccount.CodeRecord, []byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if !r.consumed && r.rec.Purpose == purpose && r.rec.Subject == subject {
			return r.rec, slices.Clone(r.hash), true, nil
		}
	}
	return localaccount.CodeRecord{}, nil, false, nil
}

func (s *Codes) BumpCodeAttempts(_ context.Context, id string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[id]
	if !ok {
		return 0, nil
	}
	r.rec.Attempts++
	return r.rec.Attempts, nil
}

func (s *Codes) ConsumeCode(_ context.Context, id string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rows[id]
	if !ok || r.consumed {
		return false, nil
	}
	r.consumed = true
	return true, nil
}

func (s *Codes) DeleteCodesBySubject(_ context.Context, subject string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for id, r := range s.rows {
		if r.rec.Subject == subject {
			delete(s.rows, id)
			n++
		}
	}
	return n, nil
}

func (s *Codes) PurgeCodes(_ context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for id, r := range s.rows {
		if r.rec.ExpiresAt.Before(before) {
			delete(s.rows, id)
			n++
		}
	}
	return n, nil
}
