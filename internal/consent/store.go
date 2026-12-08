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
// consents 表不删行: 撤销只写 revoked_at, 再次同意新开一行 —— 表本身就是完整的记录。
// 「已授权的应用」页列出未撤销的同意, 逐条撤销; 撤销时连带让这个授权签出的 refresh 作废。
package consent

import (
	"context"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Record 对应 consents 表: 一次「允许」。
type Record struct {
	ID       int64  `gorm:"column:id;primaryKey"`
	UserID   int64  `gorm:"column:user_id"`
	ClientID string `gorm:"column:client_id"`
	// Resource 允许访问的资源; 空 = 只是登录 (把身份交给这个客户端)
	Resource string `gorm:"column:resource"`
	// Scope 允许的范围, 空格分隔
	Scope     string     `gorm:"column:scope"`
	CreatedAt time.Time  `gorm:"column:created_at"`
	RevokedAt *time.Time `gorm:"column:revoked_at"`
}

func (Record) TableName() string { return "consents" }

// Store 同意记录的存放。
//
// 内存实现与 Repository 跑同一组契约测试 (store_contract_test.go)。
type Store interface {
	// Insert 新开一行同意 (不改已有的行)。
	Insert(ctx context.Context, rec *Record) error
	// ActiveFor 某人对某客户端、某资源仍有效 (未撤销) 的同意, 按时间先后。
	ActiveFor(ctx context.Context, userID int64, clientID, resource string) ([]Record, error)
	// ListActive 某人全部仍有效的同意, 按时间先后。
	ListActive(ctx context.Context, userID int64) ([]Record, error)
	// RevokeActive 撤销某人对某客户端、某资源仍有效的全部同意 (写 revoked_at),
	// 返回被撤销的行的编号; 没有可撤销的返回空。
	RevokeActive(ctx context.Context, userID int64, clientID, resource string, at time.Time) ([]int64, error)
}

// Repository consents 表的访问。
type Repository struct {
	db *gorm.DB
}

func NewRepository(db *gorm.DB) *Repository { return &Repository{db: db} }

var _ Store = (*Repository)(nil)

func (r *Repository) Insert(ctx context.Context, rec *Record) error {
	return r.db.WithContext(ctx).Create(rec).Error
}

func (r *Repository) ActiveFor(ctx context.Context, userID int64, clientID, resource string) ([]Record, error) {
	var recs []Record
	err := r.db.WithContext(ctx).
		Where("user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL", userID, clientID, resource).
		Order("id").Find(&recs).Error
	return recs, err
}

func (r *Repository) ListActive(ctx context.Context, userID int64) ([]Record, error) {
	var recs []Record
	err := r.db.WithContext(ctx).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Order("id").Find(&recs).Error
	return recs, err
}

// RevokeActive 先查出要撤销的行, 再按编号写 revoked_at (留痕日志要记下是哪几行)。
// 两步之间被别人撤销掉的行, 第二步的条件 (revoked_at IS NULL) 会跳过它。
func (r *Repository) RevokeActive(ctx context.Context, userID int64, clientID, resource string, at time.Time) ([]int64, error) {
	recs, err := r.ActiveFor(ctx, userID, clientID, resource)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	ids := make([]int64, len(recs))
	for i, rec := range recs {
		ids[i] = rec.ID
	}
	err = r.db.WithContext(ctx).Model(&Record{}).
		Where("id IN ? AND revoked_at IS NULL", ids).
		Update("revoked_at", at).Error
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// covers 同意过的范围是否包含这次要的全部范围。
func covers(granted, requested string) bool {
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
