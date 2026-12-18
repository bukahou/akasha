package consent

import (
	"context"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// MemoryStore Store 的内存实现: 进程内、不持久化。给库自己的测试与示例用;
// 应用一般经 store.NewMemory 拿 (它把这个与授权记录的内存实现合在一起)。
//
// 与 akasha 外壳的数据库实现 (storage.ConsentStore) 跑同一组契约测试 (store/storetest)。
type MemoryStore struct {
	mu     sync.Mutex
	recs   []Record
	nextID int64
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{} }

var _ Store = (*MemoryStore)(nil)

func (m *MemoryStore) Insert(_ context.Context, rec *Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	rec.ID = m.nextID
	m.recs = append(m.recs, *rec)
	return nil
}

func (m *MemoryStore) ActiveFor(_ context.Context, userID account.UserID, clientID, resource string) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for _, r := range m.recs {
		if r.UserID == userID && r.ClientID == clientID && r.Resource == resource && r.RevokedAt == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *MemoryStore) ListActive(_ context.Context, userID account.UserID) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for _, r := range m.recs {
		if r.UserID == userID && r.RevokedAt == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *MemoryStore) RevokeActive(_ context.Context, userID account.UserID, clientID, resource string, at time.Time) ([]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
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
