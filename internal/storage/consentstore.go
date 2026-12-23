package storage

import (
	"context"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// ConsentStore consent.Store 的 GORM 实现: consents 表的访问。
type ConsentStore struct {
	db *gorm.DB
}

func NewConsentStore(db *gorm.DB) *ConsentStore { return &ConsentStore{db: db} }

var _ consent.Store = (*ConsentStore)(nil)

func (r *ConsentStore) Insert(ctx context.Context, rec *consent.Record) error {
	row, err := consentRowFrom(rec)
	if err != nil {
		return err
	}
	if err := r.db.WithContext(ctx).Create(&row).Error; err != nil {
		return err
	}
	rec.ID, rec.CreatedAt = row.ID, row.CreatedAt
	return nil
}

// ActiveFor 用户编号不是本服务给出的格式时按查不到处理 (返回空)。
func (r *ConsentStore) ActiveFor(ctx context.Context, user account.UserID, clientID, resource string) ([]consent.Record, error) {
	userID, ok := rowUserID(user)
	if !ok {
		return nil, nil
	}
	var rows []consentRow
	err := r.db.WithContext(ctx).
		Where("user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL", userID, clientID, resource).
		Order("id").Find(&rows).Error
	return consentRecords(rows), err
}

// ListActive 用户编号不是本服务给出的格式时按查不到处理 (返回空)。
func (r *ConsentStore) ListActive(ctx context.Context, user account.UserID) ([]consent.Record, error) {
	userID, ok := rowUserID(user)
	if !ok {
		return nil, nil
	}
	var rows []consentRow
	err := r.db.WithContext(ctx).
		Where("user_id = ? AND revoked_at IS NULL", userID).
		Order("id").Find(&rows).Error
	return consentRecords(rows), err
}

// consentRecords 行 → 库的同意记录; 没有行时是 nil (与直接读进 []consent.Record 时相同)。
func consentRecords(rows []consentRow) []consent.Record {
	if rows == nil {
		return nil
	}
	recs := make([]consent.Record, len(rows))
	for i := range rows {
		recs[i] = rows[i].toRecord()
	}
	return recs
}

// RevokeActive 一个事务: 先锁住还有效的那几行 (SELECT … FOR UPDATE), 再按编号写撤销时刻, 交回的就是这一次撤掉的
// (留痕日志要记下是哪几行)。同时撤销两次时, 后到的那一次等到前一次提交, 锁到的是空的, 不会把同样的行再报一遍。
// 用户编号不是本服务给出的格式时返回 errInvalidUserID, 什么都不动。
func (r *ConsentStore) RevokeActive(ctx context.Context, user account.UserID, clientID, resource string, at time.Time) ([]int64, error) {
	userID, ok := rowUserID(user)
	if !ok {
		return nil, errInvalidUserID
	}
	var ids []int64
	err := inTx(ctx, r.db, func(tx *gorm.DB) error {
		ids = nil
		err := tx.Model(&consentRow{}).Clauses(clause.Locking{Strength: clause.LockingStrengthUpdate}).
			Where("user_id = ? AND client_id = ? AND resource = ? AND revoked_at IS NULL", userID, clientID, resource).
			Order("id").Pluck("id", &ids).Error
		if err != nil || len(ids) == 0 {
			return err
		}
		return tx.Model(&consentRow{}).Where("id IN ?", ids).Update("revoked_at", at).Error
	})
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	return ids, nil
}
