package consent

import (
	"context"
	"sync"
	"time"
)

// 同意记录存储的契约 (consenttest 包): 内存实现与数据库实现 (akasha 外壳的 storage.ConsentStore)
// 跑同一组断言。

// memStore Store 的内存实现, 只给测试用。
type memStore struct {
	mu     sync.Mutex
	recs   []Record
	nextID int64
	err    error // 非 nil 时每个方法都返回它 (模拟库出错)
}

var _ Store = (*memStore)(nil)

func (m *memStore) Insert(_ context.Context, rec *Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.nextID++
	rec.ID = m.nextID
	m.recs = append(m.recs, *rec)
	return nil
}

func (m *memStore) ActiveFor(_ context.Context, userID int64, clientID, resource string) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	var out []Record
	for _, r := range m.recs {
		if r.UserID == userID && r.ClientID == clientID && r.Resource == resource && r.RevokedAt == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memStore) ListActive(_ context.Context, userID int64) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	var out []Record
	for _, r := range m.recs {
		if r.UserID == userID && r.RevokedAt == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *memStore) RevokeActive(_ context.Context, userID int64, clientID, resource string, at time.Time) ([]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	var ids []int64
	for i := range m.recs {
		r := &m.recs[i]
		if r.UserID == userID && r.ClientID == clientID && r.Resource == resource && r.RevokedAt == nil {
			t := at
			r.RevokedAt = &t
			ids = append(ids, r.ID)
		}
	}
	return ids, nil
}
