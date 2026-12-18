package storage

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// GrantStore op.GrantRecords 与 op.PairwiseSubStore 的 GORM 实现: auth_codes / refresh_tokens
// 两表 (授权记录) 与 pairwise_subs 表 (sub 的反查映射), 另有清理过期凭证 (op.Janitor 用)。
//
// 只管存取, 每个方法一条语句 (ExpireGrant 两条)。一次性、重放、过期、核对的判定在
// op.Grants 里 (协议核心), 这里不做任何判断。
type GrantStore struct {
	db *gorm.DB
}

func NewGrantStore(db *gorm.DB) *GrantStore {
	return &GrantStore{db: db}
}

var (
	_ op.GrantRecords     = (*GrantStore)(nil)
	_ op.PairwiseSubStore = (*GrantStore)(nil)
	_ op.ExpiredPurger    = (*GrantStore)(nil)
)

func (r *GrantStore) InsertCode(ctx context.Context, ac *op.AuthCode) error {
	row, err := authCodeRowFrom(ac)
	if err != nil {
		return err
	}
	if err := r.db.WithContext(ctx).Create(&row).Error; err != nil {
		return err
	}
	ac.ID = row.ID
	return nil
}

// FindCode 按哈希取授权码。查不到返回 nil 与 nil; 查询出错返回那个错误。
func (r *GrantStore) FindCode(ctx context.Context, hash string) (*op.AuthCode, error) {
	var row authCodeRow
	err := r.db.WithContext(ctx).Where("code_hash = ?", hash).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return row.toAuthCode(), nil
}

// ConsumeCodeIfFresh UPDATE ... WHERE consumed = 0 AND expires_at > ?: 命中一行才算标上
// (一次性, 防并发双兑)。条件里的 consumed = 0 让"匹配"与"改变"的行数相同,
// 连接参数怎么计 RowsAffected 结果都一样。
func (r *GrantStore) ConsumeCodeIfFresh(ctx context.Context, hash string, now time.Time) (bool, error) {
	res := r.db.WithContext(ctx).Model(&authCodeRow{}).
		Where("code_hash = ? AND consumed = 0 AND expires_at > ?", hash, now).
		Update("consumed", true)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (r *GrantStore) InsertRefresh(ctx context.Context, rt *op.RefreshToken) error {
	row, err := refreshTokenRowFrom(rt)
	if err != nil {
		return err
	}
	if err := r.db.WithContext(ctx).Create(&row).Error; err != nil {
		return err
	}
	rt.ID = row.ID
	return nil
}

// FindRefresh 按哈希取 refresh。查不到返回 nil 与 nil; 查询出错返回那个错误。
func (r *GrantStore) FindRefresh(ctx context.Context, hash string) (*op.RefreshToken, error) {
	var row refreshTokenRow
	err := r.db.WithContext(ctx).Where("token_hash = ?", hash).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return row.toRefreshToken(), nil
}

// RevokeRefreshIfActive UPDATE ... WHERE revoked = 0 AND expires_at > ?: 命中一行才算标上。
func (r *GrantStore) RevokeRefreshIfActive(ctx context.Context, hash string, now time.Time) (bool, error) {
	res := r.db.WithContext(ctx).Model(&refreshTokenRow{}).
		Where("token_hash = ? AND revoked = 0 AND expires_at > ?", hash, now).
		Update("revoked", true)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

// RevokeFamily 撤销一个令牌家族中所有仍然有效的 refresh token, 返回撤销条数。
// 空 family_id 什么都不做 (见 op.GrantRecords)。
func (r *GrantStore) RevokeFamily(ctx context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	res := r.db.WithContext(ctx).Model(&refreshTokenRow{}).
		Where("family_id = ? AND revoked = 0", familyID).
		Update("revoked", true)
	return res.RowsAffected, res.Error
}

// ExpireFamily 撤销接口用: 让这一组仍有效的 refresh 在 at 过期。空 family_id 什么都不做。
func (r *GrantStore) ExpireFamily(ctx context.Context, familyID string, at time.Time) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	res := r.db.WithContext(ctx).Model(&refreshTokenRow{}).Where("revoked = 0 AND expires_at > ?", at).
		Where("family_id = ?", familyID).
		Update("expires_at", at)
	return res.RowsAffected, res.Error
}

// ExpireRefresh 撤销接口用: 没有家族标识的老记录只动它自己。
func (r *GrantStore) ExpireRefresh(ctx context.Context, hash string, at time.Time) (int64, error) {
	res := r.db.WithContext(ctx).Model(&refreshTokenRow{}).Where("revoked = 0 AND expires_at > ?", at).
		Where("token_hash = ?", hash).
		Update("expires_at", at)
	return res.RowsAffected, res.Error
}

// ExpireGrant 让 (用户, client, 资源) 仍有效的 refresh 与未兑换的授权码立即过期 (契约见 op.GrantRecords)。
// 用户编号不是本服务给出的格式时返回 errInvalidUserID, 什么都不动。
//
// 过期时刻截到秒: 列只存到秒, 带小数写进去会被进位成下一秒, 那一秒里凭证还算有效。
// 过期的行照常由 op.Janitor 在保留期后清掉。
func (r *GrantStore) ExpireGrant(ctx context.Context, user account.UserID, clientID, resource string, now time.Time) (int64, error) {
	userID, ok := rowUserID(user)
	if !ok {
		return 0, errInvalidUserID
	}
	at := now.Truncate(time.Second)
	refresh := r.db.WithContext(ctx).Model(&refreshTokenRow{}).
		Where("user_id = ? AND client_id = ? AND revoked = 0 AND expires_at > ?", userID, clientID, at)
	res := whereResource(refresh, resource).Update("expires_at", at)
	if res.Error != nil {
		return 0, res.Error
	}
	codes := r.db.WithContext(ctx).Model(&authCodeRow{}).
		Where("user_id = ? AND client_id = ? AND consumed = 0 AND expires_at > ?", userID, clientID, at)
	if err := whereResource(codes, resource).Update("expires_at", at).Error; err != nil {
		return 0, err
	}
	return res.RowsAffected, nil
}

// whereResource 按资源过滤; 空串同时认 NULL (加列之前、以及旧版本程序写的行)。
func whereResource(q *gorm.DB, resource string) *gorm.DB {
	if resource == "" {
		return q.Where("(resource = '' OR resource IS NULL)")
	}
	return q.Where("resource = ?", resource)
}

// RecordPairwiseSub 登记一条 sub → user 映射 (已存在则忽略)。
//
// 每次签发 token 时调用。用 INSERT IGNORE 而非"先查后插": 同一用户重复登录会
// 反复走到这里, 先查后插在并发下会撞唯一索引; 交给数据库幂等处理最省事。
// 用户编号不是本服务给出的格式时返回 errInvalidUserID, 什么都不写。
func (r *GrantStore) RecordPairwiseSub(ctx context.Context, clientID, sub string, user account.UserID) error {
	userID, ok := rowUserID(user)
	if !ok {
		return errInvalidUserID
	}
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&pairwiseSubRow{ClientID: clientID, Sub: sub, UserID: userID}).Error
}

// LookupPairwiseSub 由 (client_id, sub) 反查用户编号; 查不到返回空串。
func (r *GrantStore) LookupPairwiseSub(ctx context.Context, clientID, sub string) (account.UserID, error) {
	var rec pairwiseSubRow
	err := r.db.WithContext(ctx).
		Where("client_id = ? AND sub = ?", clientID, sub).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return userIDOf(rec.UserID), nil
}

// PurgeExpired 删除早已过期的一次性凭证, 返回两表各删了多少行。
//
// ⚠️ 这是本仓唯一的 DELETE。WHERE 写错的后果不是报错, 而是【把还在用的
// refresh token 删掉】—— 所有用户在下次刷新时被静默登出, 且无从追溯。
// 所以判据写得保守: 只删过期时刻早于截止时刻的行; 截止时刻由清理任务按保留期算好传入
// (见 op.ExpiredPurger), 测试可以直接给。
//
// 两条 DELETE 不放在一个事务里: 它们互不相关, 前者成功后者失败也没有一致性
// 问题, 下一轮会把剩下的清掉。
func (r *GrantStore) PurgeExpired(ctx context.Context, codesBefore, refreshesBefore time.Time) (codes, refreshes int64, err error) {
	res := r.db.WithContext(ctx).
		Where("expires_at < ?", codesBefore).
		Delete(&authCodeRow{})
	if res.Error != nil {
		return 0, 0, res.Error
	}
	codes = res.RowsAffected

	res = r.db.WithContext(ctx).
		Where("expires_at < ?", refreshesBefore).
		Delete(&refreshTokenRow{})
	if res.Error != nil {
		return codes, 0, res.Error
	}
	return codes, res.RowsAffected, nil
}
