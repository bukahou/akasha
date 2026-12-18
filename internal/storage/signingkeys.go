package storage

import (
	"context"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/bukahou/akasha/pkg/idp/keys"
)

// signingKeyRow 对应 signing_keys 表。
// 表里**只有公钥** —— 私钥入库等于把保险箱钥匙锁进保险箱里, 一次拖库全线失守。
type signingKeyRow struct {
	ID        int64  `gorm:"column:id;primaryKey"`
	Kid       string `gorm:"column:kid"`
	PublicPEM string `gorm:"column:public_pem"`
}

func (signingKeyRow) TableName() string { return "signing_keys" }

// SigningKeyStore 公钥登记簿 (keys.KeyRegistry) 的实现: signing_keys 表。
// 解析与校验 PEM、跳过坏行由 keys 包做, 这里只存取。
type SigningKeyStore struct {
	db *gorm.DB
}

func NewSigningKeyStore(db *gorm.DB) *SigningKeyStore { return &SigningKeyStore{db: db} }

var _ keys.KeyRegistry = (*SigningKeyStore)(nil)

// Label 日志里称呼这个登记簿的名字 (keys 包据此写「signing_keys 里有在用的行用不了」等)。
func (s *SigningKeyStore) Label() string { return signingKeyRow{}.TableName() }

// ListActiveKeys 全部未停用的行, 按 id (登记先后) 排列。
func (s *SigningKeyStore) ListActiveKeys(ctx context.Context) ([]keys.KeyRecord, error) {
	var rows []signingKeyRow
	if err := s.db.WithContext(ctx).Where("retired_at IS NULL").Order("id").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]keys.KeyRecord, 0, len(rows))
	for _, row := range rows {
		out = append(out, keys.KeyRecord{Kid: row.Kid, PublicPEM: row.PublicPEM})
	}
	return out, nil
}

// RegisterKey 把公钥登记进 signing_keys; 已有同一 kid 的行时什么都不动。
//
// 用数据库自己的"已存在就不动"(INSERT … ON DUPLICATE KEY UPDATE id = id), 不先查后插:
// 两个实例同时用同一把新密钥启动时, 先查后插会让后到的那个撞唯一索引起不来。
// 已停用的行保持停用。
func (s *SigningKeyStore) RegisterKey(ctx context.Context, rec keys.KeyRecord) error {
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).
		Create(&signingKeyRow{Kid: rec.Kid, PublicPEM: rec.PublicPEM}).Error
}
