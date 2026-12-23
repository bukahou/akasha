package storage

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// GrantStore op.GrantRecords 与 op.PairwiseSubStore 的 GORM 实现: auth_codes / refresh_tokens
// 两表 (授权记录) 与 pairwise_subs 表 (sub 的反查映射), 另有清理过期凭证 (op.Janitor 用)。
//
// 只管存取, 每个方法一条语句或一个事务 (见 tx.go)。一次性、重放、过期、核对的判定在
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
	_ op.ClientExpirer    = (*GrantStore)(nil)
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

// ExchangeCode 一个事务: UPDATE ... WHERE consumed = 0 AND expires_at > ? 命中一行才算标上
// (一次性, 防并发双兑), 标上了再登记 next。条件里的 consumed = 0 让"匹配"与"改变"的行数相同,
// 连接参数怎么计 RowsAffected 结果都一样。
func (r *GrantStore) ExchangeCode(ctx context.Context, codeHash string, now time.Time, next *op.RefreshToken) (bool, error) {
	return r.settle(ctx, &authCodeRow{}, "code_hash = ?", codeHash, next, func(row *gorm.DB) *gorm.DB {
		return row.Where("consumed = 0 AND expires_at > ?", now).Update("consumed", true)
	})
}

// RotateRefresh 同 ExchangeCode: 换掉旧的 (记下时刻) 与登记 next 在一个事务里。
// 换掉的时刻截到秒: 列只存到秒, 带小数写进去会被进位成下一秒, 重用宽限就长了。
func (r *GrantStore) RotateRefresh(ctx context.Context, oldHash string, now time.Time, next *op.RefreshToken) (bool, error) {
	return r.settle(ctx, &refreshTokenRow{}, "token_hash = ?", oldHash, next, func(row *gorm.DB) *gorm.DB {
		return row.Where("revoked = 0 AND expires_at > ?", now).
			Updates(map[string]any{"revoked": true, "replaced_at": now.Truncate(time.Second)})
	})
}

// settle 把 model 表里 byHash 找到的那一行用 mark 标掉, 命中了再登记 next (nil = 没有要登记的), 在一个事务里。
// 没命中返回 false; 登记失败时连同标记一起回滚, 旧的仍可用。
//
// 条件与标记在同一条语句里, 并发时只有一个命中; 另一个等在行锁上, 等到时 next 已经提交 —— 它判出重放、
// 作废整组时不会漏掉那一张。
//
// 先按哈希找出行号 (一行的行号不变, 不必在事务里), 再按行号更新: 按哈希更新时 TiDB 先锁唯一索引、后锁行,
// 而撤销 (按用户、按组更新) 先锁行、后锁唯一索引, 两条语句单独就会互相死锁。
func (r *GrantStore) settle(ctx context.Context, model any, byHash, hash string, next *op.RefreshToken, mark func(row *gorm.DB) *gorm.DB) (bool, error) {
	var row refreshTokenRow
	if next != nil {
		var err error
		if row, err = refreshTokenRowFrom(next); err != nil {
			return false, err
		}
	}
	var ids []int64
	if err := r.db.WithContext(ctx).Model(model).Where(byHash, hash).Pluck("id", &ids).Error; err != nil || len(ids) == 0 {
		return false, err
	}
	var won bool
	err := inTx(ctx, r.db, func(tx *gorm.DB) error {
		res := mark(tx.Model(model).Where("id = ?", ids[0]))
		won = res.RowsAffected > 0
		if res.Error != nil || !won || next == nil {
			return res.Error
		}
		row.ID = next.ID // 重来时上一次分到的编号不算数
		return tx.Create(&row).Error
	})
	if err != nil {
		return false, err
	}
	if won && next != nil {
		next.ID = row.ID
	}
	return won, nil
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

// RevokeFamily 撤销一个令牌家族中所有仍然有效的 refresh token, 返回撤销条数。
// 空 family_id 什么都不做 (见 op.GrantRecords)。
func (r *GrantStore) RevokeFamily(ctx context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	return updateRows(func() *gorm.DB {
		return r.db.WithContext(ctx).Model(&refreshTokenRow{}).
			Where("family_id = ? AND revoked = 0", familyID).
			Update("revoked", true)
	})
}

// ExpireFamily 撤销接口用: 让这一组仍有效的 refresh 在 at 过期。空 family_id 什么都不做。
func (r *GrantStore) ExpireFamily(ctx context.Context, familyID string, at time.Time) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	at = at.Truncate(time.Second) // 见 ExpireGrant
	return updateRows(func() *gorm.DB {
		return r.db.WithContext(ctx).Model(&refreshTokenRow{}).Where("revoked = 0 AND expires_at > ?", at).
			Where("family_id = ?", familyID).
			Update("expires_at", at)
	})
}

// ExpireRefresh 撤销接口用: 没有家族标识的老记录只动它自己。
func (r *GrantStore) ExpireRefresh(ctx context.Context, hash string, at time.Time) (int64, error) {
	at = at.Truncate(time.Second) // 见 ExpireGrant
	return updateRows(func() *gorm.DB {
		return r.db.WithContext(ctx).Model(&refreshTokenRow{}).Where("revoked = 0 AND expires_at > ?", at).
			Where("token_hash = ?", hash).
			Update("expires_at", at)
	})
}

// ExpireGrant 让 (用户, client, 资源) 未兑换的授权码与仍有效的 refresh 立即过期 (契约见 op.GrantRecords; 做法见 expireGrants)。
// 用户编号不是本服务给出的格式时返回 errInvalidUserID, 什么都不动。
func (r *GrantStore) ExpireGrant(ctx context.Context, user account.UserID, clientID, resource string, now time.Time) (int64, error) {
	userID, ok := rowUserID(user)
	if !ok {
		return 0, errInvalidUserID
	}
	return r.expireGrants(ctx, now, func(q *gorm.DB) *gorm.DB {
		return whereResource(q.Where("user_id = ? AND client_id = ?", userID, clientID), resource)
	})
}

// ExpireClient 见 op.ClientExpirer: 与 ExpireGrant 同一个事务, 只是按 client_id 挑。没有单独的 client_id 索引, 是一次全表扫描:
// 只在客户端的说明文件写了别的网址时才做, 次数受取文件的限量管着。
func (r *GrantStore) ExpireClient(ctx context.Context, clientID string, now time.Time) (int64, error) {
	return r.expireGrants(ctx, now, func(q *gorm.DB) *gorm.DB { return q.Where("client_id = ?", clientID) })
}

// expireGrants which 挑出的那些授权: 未兑换的授权码与仍有效的 refresh 在 now 过期, 在一个事务里; 返回 refresh 的条数。
// 先授权码、后 refresh: 正在兑换的那张授权码上有行锁, 等到它时兑换已经提交, 接着扫 refresh 就看得见它登记的那一张。
//
// 过期时刻截到秒: 列只存到秒, 带小数写进去会被进位成下一秒, 那一秒里凭证还算有效。
// 过期的行照常由 op.Janitor 清掉: refresh 留到整条链结束; at 是 Unix 0 时的授权码早已过了保留期, 下一轮就删。
func (r *GrantStore) expireGrants(ctx context.Context, now time.Time, which func(q *gorm.DB) *gorm.DB) (int64, error) {
	at := now.Truncate(time.Second)
	var expired int64
	err := inTx(ctx, r.db, func(tx *gorm.DB) error {
		codes := tx.Model(&authCodeRow{}).Where("consumed = 0 AND expires_at > ?", at)
		if err := which(codes).Update("expires_at", at).Error; err != nil {
			return err
		}
		res := which(tx.Model(&refreshTokenRow{}).Where("revoked = 0 AND expires_at > ?", at)).Update("expires_at", at)
		expired = res.RowsAffected
		return res.Error
	})
	if err != nil {
		return 0, err
	}
	return expired, nil
}

// whereResource 按资源过滤; 空串同时认 NULL (加列之前、以及旧版本程序写的行)。
func whereResource(q *gorm.DB, resource string) *gorm.DB {
	if resource == "" {
		return q.Where("(resource = '' OR resource IS NULL)")
	}
	return q.Where("resource = ?", resource)
}

// RecordPairwiseSub 登记一条 sub → user 映射 (已有时改成这个用户, 理由见 op.PairwiseSubStore)。
//
// 每次签发 token 时调用。用 ON DUPLICATE KEY UPDATE 而非"先查后插": 同一用户重复登录会
// 反复走到这里, 先查后插在并发下会撞唯一索引; 交给数据库幂等处理最省事。
// 用户编号不是本服务给出的格式时返回 errInvalidUserID, 什么都不写。
func (r *GrantStore) RecordPairwiseSub(ctx context.Context, clientID, sub string, user account.UserID) error {
	userID, ok := rowUserID(user)
	if !ok {
		return errInvalidUserID
	}
	return store.RetryOnDeadlock(func() error {
		return r.db.WithContext(ctx).
			Clauses(clause.OnConflict{DoUpdates: clause.AssignmentColumns([]string{"user_id"})}).
			Create(&pairwiseSubRow{ClientID: clientID, Sub: sub, UserID: userID}).Error
	})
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

// purgeBatch 清理一批最多删多少行。
const purgeBatch = 1000

// PurgeExpired 删除早已过期的一次性凭证, 返回两表各删了多少行。
//
// ⚠️ 这里的 DELETE, WHERE 写错的后果不是报错, 而是【把还在用的
// refresh token 删掉】—— 所有用户在下次刷新时被静默登出, 且无从追溯。
// 所以判据写得保守: 授权码与没有链起点的旧 refresh 按过期时刻, 其余 refresh 按这条链的起点
// (用过的那一张要留到整条链结束, 才认得出重放); 截止时刻由清理任务按保留期算好传入
// (见 op.ExpiredPurger), 测试可以直接给。
//
// 三条 DELETE 不放在一个事务里: 它们互不相关, 前者成功后者失败也没有一致性
// 问题, 下一轮会把剩下的清掉。每一条又分批, 每批各自提交: 一条不限量的 DELETE 会锁住全部过期的行。
// 用的索引: idx_expires (auth_codes)、idx_family_started (refresh_tokens; 两条都用它)。
func (r *GrantStore) PurgeExpired(ctx context.Context, before op.PurgeCutoffs) (codes, refreshes int64, err error) {
	codes, err = r.deleteBatches(ctx, &authCodeRow{}, "expires_at", before.CodesExpired, "")
	if err != nil {
		return codes, 0, err
	}
	refreshes, err = r.deleteBatches(ctx, &refreshTokenRow{}, "family_started_at", before.RefreshFamiliesStarted, "")
	if err != nil {
		return codes, refreshes, err
	}
	undated, err := r.deleteBatches(ctx, &refreshTokenRow{}, "expires_at", before.UndatedRefreshesExpired, "family_started_at IS NULL")
	return codes, refreshes + undated, err
}

// deleteBatches 一批一批删掉 column 早于 before (另外满足 where, 可空) 的行, 早的先删, 到删完为止。
// 中途出错或 ctx 取消时返回已删的行数与错误, 重跑接着删。column 与 where 是本文件写死的文字。
func (r *GrantStore) deleteBatches(ctx context.Context, model any, column string, before time.Time, where string) (int64, error) {
	var total int64
	for {
		var n int64
		err := inTx(ctx, r.db, func(tx *gorm.DB) error {
			q := tx.Where(clause.Lt{Column: clause.Column{Name: column}, Value: before})
			if where != "" {
				q = q.Where(where)
			}
			res := q.Order(clause.OrderByColumn{Column: clause.Column{Name: column}}).Limit(purgeBatch).Delete(model)
			n = res.RowsAffected
			return res.Error
		})
		if err != nil {
			return total, err // 这一批没提交, 一行都没删
		}
		total += n
		if n < purgeBatch {
			return total, nil
		}
	}
}
