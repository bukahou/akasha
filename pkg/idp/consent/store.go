// Package consent 同意: 授权前问用户「允许 / 拒绝」, 记下同意, 让用户查看与撤销。
//
// # 谁要问
//
// 要不要问由协议核心 (op) 按客户端与请求决定: 部署者标明 skip_consent 的客户端登录与访问
// 自己的资源时不问;
// 其余的先看同意记录 (同一人、同一客户端、同一资源、范围没扩大就不再问), 回调到本机的
// 每次都问 (RFC 8252 §8.6: 证明不了接收方是谁)。本包负责「问」与「记」:
//
//	op.CompleteAuthorize ── 要问 ──▶ Ask: 停车的请求与用户编号加密进 cookie, 送去 /consent
//	/consent (GET)  显示同意页
//	/consent (POST) 允许 → 记一行同意 → 交回 op 签授权码; 拒绝 → op 回投 access_denied
//
// # 记录
//
// 同意记录不删行: 撤销只写撤销时刻, 再次同意新开一行 —— 记录本身就是完整的历史。
// 「已授权的应用」页列出未撤销的同意, 逐条撤销; 撤销时连带让这个授权签出的 refresh 作废。
package consent

import (
	"context"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// Record 一次「允许」(一行同意记录)。
type Record struct {
	ID       int64
	UserID   account.UserID
	ClientID string
	// Resource 允许访问的资源; 空 = 只是登录 (把身份交给这个客户端)
	Resource string
	// Scope 允许的范围, 空格分隔
	Scope     string
	CreatedAt time.Time
	RevokedAt *time.Time
}

// Store 同意记录的存放。
//
// 内存实现 (MemoryStore) 与数据库实现 (akasha 外壳的 storage.ConsentStore) 跑同一组契约测试 (store/storetest)。
type Store interface {
	// Insert 新开一行同意 (不改已有的行)。
	Insert(ctx context.Context, rec *Record) error
	// ActiveFor 某人对某客户端、某资源仍有效 (未撤销) 的同意, 按时间先后。
	ActiveFor(ctx context.Context, userID account.UserID, clientID, resource string) ([]Record, error)
	// ListActive 某人全部仍有效的同意, 按时间先后。
	ListActive(ctx context.Context, userID account.UserID) ([]Record, error)
	// RevokeActive 撤销某人对某客户端、某资源仍有效的全部同意 (写 revoked_at),
	// 返回被撤销的行的编号; 没有可撤销的返回空。
	RevokeActive(ctx context.Context, userID account.UserID, clientID, resource string, at time.Time) ([]int64, error)
}

// NamedStore 另存得下程序自称的名字的 Store (没人核实过; 用户查看连着哪些程序时显示)。没实现它的照旧用 Insert。
type NamedStore interface {
	Store
	// InsertNamed 同 Insert, 另存 claimedName (可空)。
	InsertNamed(ctx context.Context, rec *Record, claimedName string) error
}

// covers 同意过的范围是否包含这次要的全部范围。
//
// 范围为空表示不分范围 (要的是整个资源): 只有同样不分范围的同意才包含它。同意过其中几项之后, 资源改成不分范围的,
// 要重新问。
func covers(granted, requested string) bool {
	if strings.TrimSpace(requested) == "" {
		return strings.TrimSpace(granted) == ""
	}
	have := map[string]bool{}
	for _, s := range strings.Fields(granted) {
		have[s] = true
	}
	for _, s := range strings.Fields(requested) {
		if !have[s] {
			return false
		}
	}
	return true
}
