package consent

import (
	"context"
	"slices"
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

// ConsentByID 按行号取一条记录 (含已撤销的), 没有返回 nil 与 nil。不在 Store 接口里: 给契约测试
// (storetest.Env.ConsentByID) 看撤销之后的行。
func (m *MemoryStore) ConsentByID(_ context.Context, id int64) (*Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.recs {
		if r.ID == id {
			out := r
			return &out, nil
		}
	}
	return nil, nil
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

// DeleteUserConsents 删掉这个用户的全部同意记录 (含已撤销的; 注销时, 见 store.UserGrantEraser)。
// 同意记录平时不删行, 只有注销例外。
func (m *MemoryStore) DeleteUserConsents(_ context.Context, userID account.UserID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = slices.DeleteFunc(m.recs, func(r Record) bool { return r.UserID == userID })
	return nil
}
