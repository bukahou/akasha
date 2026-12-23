package store

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// MCPRecords MCP 入口 (mcpaccess) 的存储: 授权码、refresh 与访问令牌、用户点过的允许、停车的授权请求。
//
// 只管存取, 判定 (一次性、重放、过期、管多久) 在协议核心与 mcpaccess 里。现成的实现: sqlstore.MCPRecords (SQLite、
// MySQL / TiDB) 与 NewMCPMemory (测试与示例用); 自己实现的要跑通 storetest.RunMCP。
//
// 凭证一律只交来哈希 (op.HashOpaque), 实现方从不经手明文。编号 (用户编号、client_id) 按字节比较: 只差大小写的是两个。
// 会互相等待的数据库上, 事务里锁表的先后全仓统一: 授权码 → refresh 与访问令牌 → 允许的记录 (见 op.GrantRecords)。
type MCPRecords interface {
	// AccessTokenRecords 授权码、refresh 与访问令牌。它的 PurgeExpired 另把过期时刻早于 CodesExpired 的停车请求一起删掉
	// (不计入返回的条数)。
	op.AccessTokenRecords
	// NamedStore 用户点过的允许 (撤销只写时刻, 不删行), 连同程序当时自称的名字
	consent.NamedStore

	// ParkRequest 存下一个停车的授权请求, 到 r.ExpiresAt 为止有效。同一 HandleHash 已存在时返回错误。
	ParkRequest(ctx context.Context, r *ParkedRequest) error
	// FindParkedRequest 按句柄的哈希取 (不论过期没有); 没有返回 nil 与 nil。
	FindParkedRequest(ctx context.Context, handleHash string) (*ParkedRequest, error)

	// ClaimedNames 这个用户还没撤销的允许里, 每个程序最近一次自称的名字; 键是 client_id, 没有名字的不在里面。
	ClaimedNames(ctx context.Context, userID account.UserID) (map[string]string, error)
	// LastIssuedAt 每个程序最近一次替这个用户签出 resource 的访问令牌 (连接或续期) 的时刻, 不论那一张还有没有效; 键是 client_id。
	LastIssuedAt(ctx context.Context, userID account.UserID, resource string) (map[string]time.Time, error)

	// ClientExpirer 作废一个程序名下的全部 (它的说明文件写的是别的网址时)
	op.ClientExpirer
	// ExpireUser 断开这个用户的全部程序时最后调一次: 他名下 (不论哪个程序、哪个 MCP 地址) 还有效的授权码与 refresh 在 now 过期,
	// 访问令牌一起作废, 在一个事务里; 返回 refresh 的条数。允许的记录不动。
	ExpireUser(ctx context.Context, userID account.UserID, now time.Time) (int64, error)
	// EraseUser 注销: 删掉这个用户的全部授权码、refresh、访问令牌与允许的记录 (含已撤销的), 在一个事务里。没有行时返回 nil;
	// 编号为空时返回错误, 什么都不删。
	EraseUser(ctx context.Context, userID account.UserID) error
}

// ParkedRequest 一个停车的授权请求: 用户登录与点允许期间存在服务端, 应用手里只有它的句柄。
type ParkedRequest struct {
	// HandleHash 句柄的哈希 (op.HashOpaque)
	HandleHash string
	// Request 停车的请求 (授权端点的本站路径加查询串; 最长 MaxParkedRequestBytes 字节)。里面没有凭证
	Request   string
	ExpiresAt time.Time
}

// MaxParkedRequestBytes ParkedRequest.Request 最长多少字节 (自己建表的照着留列宽)。
const MaxParkedRequestBytes = 4096

// MCPMemory MCPRecords 的内存实现: 进程内、不持久化, 重启之后全部程序都要重新连接。给测试与示例用。
type MCPMemory struct {
	*op.MemoryRecords
	*consent.MemoryStore

	mu     sync.Mutex
	parked map[string]ParkedRequest
	names  map[int64]string // 键: 允许的记录的行号
}

var _ MCPRecords = (*MCPMemory)(nil)

func NewMCPMemory() *MCPMemory {
	return &MCPMemory{MemoryRecords: op.NewMemoryRecords(), MemoryStore: consent.NewMemoryStore(),
		parked: map[string]ParkedRequest{}, names: map[int64]string{}}
}

// errDuplicateHandle 同一句柄登记第二次 (对应数据库的唯一索引冲突)。
var errDuplicateHandle = errors.New("同一句柄已存在")

func (m *MCPMemory) ParkRequest(_ context.Context, r *ParkedRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.parked[r.HandleHash]; exists {
		return errDuplicateHandle
	}
	m.parked[r.HandleHash] = *r
	return nil
}

func (m *MCPMemory) FindParkedRequest(_ context.Context, handleHash string) (*ParkedRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.parked[handleHash]
	if !ok {
		return nil, nil
	}
	return &r, nil
}

func (m *MCPMemory) PurgeExpired(ctx context.Context, before op.PurgeCutoffs) (codes, refreshes int64, err error) {
	m.mu.Lock()
	for k, r := range m.parked {
		if r.ExpiresAt.Before(before.CodesExpired) {
			delete(m.parked, k)
		}
	}
	m.mu.Unlock()
	return m.MemoryRecords.PurgeExpired(ctx, before)
}

func (m *MCPMemory) InsertNamed(ctx context.Context, rec *consent.Record, claimedName string) error {
	if err := m.MemoryStore.Insert(ctx, rec); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.names[rec.ID] = claimedName
	return nil
}

func (m *MCPMemory) ClaimedNames(ctx context.Context, userID account.UserID) (map[string]string, error) {
	recs, err := m.MemoryStore.ListActive(ctx, userID)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]string{}
	for _, rec := range recs { // 按先后: 后面的覆盖前面的
		if name := m.names[rec.ID]; name != "" {
			out[rec.ClientID] = name
		}
	}
	return out, nil
}

func (m *MCPMemory) EraseUser(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return errEmptyUserID
	}
	if err := m.MemoryRecords.DeleteUserRecords(ctx, userID); err != nil {
		return err
	}
	return m.MemoryStore.DeleteUserConsents(ctx, userID)
}
