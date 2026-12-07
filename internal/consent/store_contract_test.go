package consent

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage/storagetest"
)

// 同意记录存储的契约: 内存实现与 Repository (真实数据库) 跑同一组断言。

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

func TestStoreContract_Memory(t *testing.T) {
	runStoreContract(t, func(*testing.T) (Store, string) {
		return &memStore{}, fmt.Sprintf("mem-%d", time.Now().UnixNano())
	})
}

func TestStoreContract_Database(t *testing.T) {
	db := storagetest.Open(t)
	runStoreContract(t, func(t *testing.T) (Store, string) {
		tag := fmt.Sprintf("consent-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			if err := db.Where("client_id LIKE ?", tag+"%").Delete(&Record{}).Error; err != nil {
				t.Errorf("清理测试数据失败: %v", err)
			}
		})
		return NewRepository(db), tag
	})
}

// runStoreContract tag 是这个用例独有的标记, client_id 都以它开头 (真实库是共用的开发库)。
func runStoreContract(t *testing.T, newEnv func(*testing.T) (Store, string)) {
	ctx := context.Background()
	at := time.Unix(1700000000, 0).UTC()
	const user, other = int64(9_000_001), int64(9_000_002)

	t.Run("记下的同意原样取回, 按先后; 撤销只写时刻, 不删行", func(t *testing.T) {
		s, tag := newEnv(t)
		a := &Record{UserID: user, ClientID: tag + "-a", Resource: "https://api.example.test/mcp", Scope: "api.read", CreatedAt: at}
		b := &Record{UserID: user, ClientID: tag + "-a", Resource: "https://api.example.test/mcp", Scope: "api.read api.write", CreatedAt: at.Add(time.Minute)}
		login := &Record{UserID: user, ClientID: tag + "-b", Resource: "", Scope: "openid email", CreatedAt: at}
		for _, r := range []*Record{a, b, login, {UserID: other, ClientID: tag + "-a", Resource: a.Resource, Scope: "x", CreatedAt: at}} {
			if err := s.Insert(ctx, r); err != nil {
				t.Fatal(err)
			}
			if r.ID == 0 {
				t.Fatal("插入后没有拿到行号")
			}
		}
		got, err := s.ActiveFor(ctx, user, tag+"-a", a.Resource)
		if err != nil || len(got) != 2 || got[0].ID != a.ID || got[1].Scope != b.Scope || !got[0].CreatedAt.Equal(at) {
			t.Fatalf("ActiveFor = %+v (%v)", got, err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-b", ""); len(got) != 1 || got[0].Scope != "openid email" {
			t.Errorf("资源为空的同意: %+v", got)
		}
		if all, _ := s.ListActive(ctx, user); countTagged(all, tag) != 3 {
			t.Errorf("ListActive 拿到 %d 条本用例的, 期望 3", countTagged(all, tag))
		}

		ids, err := s.RevokeActive(ctx, user, tag+"-a", a.Resource, at.Add(time.Hour))
		if err != nil || len(ids) != 2 {
			t.Fatalf("撤销了 %v (%v), 期望两行", ids, err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-a", a.Resource); len(got) != 0 {
			t.Errorf("撤销后还有 %d 条有效", len(got))
		}
		// 别人的、别的客户端的不受影响
		if got, _ := s.ActiveFor(ctx, other, tag+"-a", a.Resource); len(got) != 1 {
			t.Error("撤销波及了别人的同意")
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-b", ""); len(got) != 1 {
			t.Error("撤销波及了别的客户端")
		}
		if all, _ := s.ListActive(ctx, user); countTagged(all, tag) != 1 {
			t.Errorf("撤销后 ListActive 拿到 %d 条本用例的, 期望 1 (已撤销的不列)", countTagged(all, tag))
		}
		// 再撤一次: 没有可撤销的
		if ids, err := s.RevokeActive(ctx, user, tag+"-a", a.Resource, at); err != nil || len(ids) != 0 {
			t.Errorf("再撤一次得到 %v (%v)", ids, err)
		}
		// 再次同意新开一行
		c := &Record{UserID: user, ClientID: tag + "-a", Resource: a.Resource, Scope: "api.read", CreatedAt: at.Add(2 * time.Hour)}
		if err := s.Insert(ctx, c); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag+"-a", a.Resource); len(got) != 1 || got[0].ID != c.ID {
			t.Errorf("再次同意后有效的 = %+v", got)
		}
	})

	t.Run("资源按字面区分: 空串与地址不混", func(t *testing.T) {
		s, tag := newEnv(t)
		if err := s.Insert(ctx, &Record{UserID: user, ClientID: tag, Resource: "", Scope: "openid", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.ActiveFor(ctx, user, tag, "https://api.example.test/mcp"); len(got) != 0 {
			t.Error("登录的同意被当成了资源的同意")
		}
	})
}

func countTagged(recs []Record, tag string) int {
	n := 0
	for _, r := range recs {
		if len(r.ClientID) >= len(tag) && r.ClientID[:len(tag)] == tag {
			n++
		}
	}
	return n
}

// TestCovers 同意过的范围是否包含这次要的。
func TestCovers(t *testing.T) {
	cases := []struct {
		granted, requested string
		want               bool
	}{
		{"a b", "a", true},
		{"a b", "b a", true},
		{"a b", "a b c", false},
		{"a", "", true},
		{"", "", true},
		{"", "a", false},
		{"ab", "a", false},
	}
	for _, c := range cases {
		if got := covers(c.granted, c.requested); got != c.want {
			t.Errorf("covers(%q, %q) = %v", c.granted, c.requested, got)
		}
	}
}
