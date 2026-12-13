package storage

import (
	"context"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/consent"
)

// ConsentStore consent.Store 的 GORM 实现: consents 表的访问。
type ConsentStore struct {
	db *gorm.DB
}

func NewConsentStore(db *gorm.DB) *ConsentStore { return &ConsentStore{db: db} }

var _ consent.Store = (*ConsentStore)(nil)

func (r *ConsentStore) Insert(ctx context.Context, rec *consent.Record) error {
	return r.db.WithContext(ctx).Create(rec).Error
}

func (r *ConsentStore) ActiveFor(ctx context.Context, userID int64, clientID, resource string) ([]consent.Record, error) {
	var recs []consent.Record
	err := r.db.WithContext(ctx).
		Where("user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL", userID, clientID, resource).
		Order("id").Find(&recs).Error
	return recs, err
}

func (r *ConsentStore) ListActive(ctx context.Context, userID int64) ([]consent.Record, error) {
	var recs []consent.Record
	err := r.db.WithContext(ctx).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Order("id").Find(&recs).Error
	return recs, err
}

// RevokeActive 先查出要撤销的行, 再按编号写 revoked_at (留痕日志要记下是哪几行)。
// 两步之间被别人撤销掉的行, 第二步的条件 (revoked_at IS NULL) 会跳过它。
func (r *ConsentStore) RevokeActive(ctx context.Context, userID int64, clientID, resource string, at time.Time) ([]int64, error) {
	recs, err := r.ActiveFor(ctx, userID, clientID, resource)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	ids := make([]int64, len(recs))
	for i, rec := range recs {
		ids[i] = rec.ID
	}
	err = r.db.WithContext(ctx).Model(&consent.Record{}).
		Where("id IN ? AND revoked_at IS NULL", ids).
		Update("revoked_at", at).Error
	if err != nil {
		return nil, err
	}
	return ids, nil
}
