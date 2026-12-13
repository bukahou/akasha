package storage

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/bukahou/akasha/internal/op"
)

// GrantStore op.GrantStore 与 op.PairwiseSubStore 的 GORM 实现: auth_codes / refresh_tokens
// 两表 (授权记录) 与 pairwise_subs 表 (sub 的反查映射), 另有清理过期凭证 (op.Janitor 用)。
type GrantStore struct {
	db *gorm.DB
}

func NewGrantStore(db *gorm.DB) *GrantStore {
	return &GrantStore{db: db}
}

var (
	_ op.GrantStore       = (*GrantStore)(nil)
	_ op.PairwiseSubStore = (*GrantStore)(nil)
	_ op.ExpiredPurger    = (*GrantStore)(nil)
)

func (r *GrantStore) InsertCode(ctx context.Context, ac *op.AuthCode) error {
	return r.db.WithContext(ctx).Create(ac).Error
}

// ConsumeCode 核对后原子消费一张授权码 (契约见 op.GrantStore)。
//
// 先读出记录定性, 只有"已消费"是安全事件:
//
//	code 不存在   → 无意义的请求
//	code 已过期   → 迟到的正常请求
//	code 已消费   → ⚠️ 重放。同一张一次性票被用了两次, 说明它落到了第二个人手里
//
// 第三种触发 RFC 6819 §5.2.1.1 的要求: 撤销由这张 code 签发的全部 token。
// 只拒绝这一次是不够的 —— 攻击者手上那套已经换到的 token 仍然有效。
//
// 核对通过后用 UPDATE ... WHERE consumed = 0 消费, 命中一行才算成功 (一次性,
// 防并发双兑); 没命中说明核对期间被别的请求抢先消费了 (或恰好过期), 重查一次定性。
func (r *GrantStore) ConsumeCode(ctx context.Context, code string, verify func(*op.AuthCode) error) (*op.AuthCode, error) {
	hash := op.HashOpaque(code)
	ac, err := r.findCode(ctx, hash)
	if err != nil {
		return nil, err
	}
	if ac.Consumed {
		return nil, r.codeReplayed(ctx, ac)
	}
	if !ac.ExpiresAt.After(time.Now()) {
		return nil, op.ErrCodeInvalid
	}
	if err := verify(ac); err != nil {
		return nil, err
	}
	res := r.db.WithContext(ctx).Model(&op.AuthCode{}).
		Where("code_hash = ? AND consumed = 0 AND expires_at > ?", hash, time.Now()).
		Update("consumed", true)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		again, err := r.findCode(ctx, hash)
		if err != nil {
			return nil, err
		}
		if again.Consumed {
			return nil, r.codeReplayed(ctx, again)
		}
		return nil, op.ErrCodeInvalid
	}
	ac.Consumed = true
	return ac, nil
}

// findCode 按哈希取授权码。查不到返回 op.ErrCodeInvalid; 查询出错返回那个错误。
func (r *GrantStore) findCode(ctx context.Context, hash string) (*op.AuthCode, error) {
	var ac op.AuthCode
	err := r.db.WithContext(ctx).Where("code_hash = ?", hash).First(&ac).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, op.ErrCodeInvalid
	}
	if err != nil {
		return nil, err
	}
	return &ac, nil
}

// codeReplayed 已消费的授权码又出现: 撤销它签出的整条 refresh 链, 记安全事件。
// family_id 就是这张 code 的 hash。
func (r *GrantStore) codeReplayed(ctx context.Context, ac *op.AuthCode) error {
	revoked, err := r.RevokeFamily(ctx, ac.CodeHash)
	if err != nil {
		return err
	}
	slog.WarnContext(ctx, "检测到授权码重放, 已撤销该家族全部 refresh token",
		"client_id", ac.ClientID, "revoked_count", revoked)
	return op.ErrCodeReplayed
}

func (r *GrantStore) InsertRefresh(ctx context.Context, rt *op.RefreshToken) error {
	return r.db.WithContext(ctx).Create(rt).Error
}

// ConsumeRefresh 核对后原子吊销一张 refresh (滚动刷新的前半步; 契约见 op.GrantStore)。
//
// 与 ConsumeCode 同理, "已吊销的 token 又被使用"是重放信号 —— 而且是最典型的
// 泄漏形态: 攻击者窃得 refresh 抢先用掉, 合法用户随后使用被拒。若只是拒绝,
// 系统等于"挡住了受害者、放过了攻击者", 且无人察觉。
//
// ⚠️ 已知取舍: 客户端并发刷新或网络重试也会撞上这条判定, 导致整条链被撤销、
// 用户需要重新登录。RFC 9700 讨论过这个误报, 结论是宁可误伤 —— 无法从服务端
// 区分"重试"与"窃取", 而放过后者的代价高得多。
func (r *GrantStore) ConsumeRefresh(ctx context.Context, token string, verify func(*op.RefreshToken) error) (*op.RefreshToken, error) {
	hash := op.HashOpaque(token)
	rt, err := r.findRefresh(ctx, hash)
	if err != nil {
		return nil, err
	}
	if rt.Revoked {
		return nil, r.refreshReplayed(ctx, rt)
	}
	if !rt.ExpiresAt.After(time.Now()) {
		return nil, op.ErrRefreshInvalid
	}
	if err := verify(rt); err != nil {
		return nil, err
	}
	res := r.db.WithContext(ctx).Model(&op.RefreshToken{}).
		Where("token_hash = ? AND revoked = 0 AND expires_at > ?", hash, time.Now()).
		Update("revoked", true)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		again, err := r.findRefresh(ctx, hash)
		if err != nil {
			return nil, err
		}
		if again.Revoked {
			return nil, r.refreshReplayed(ctx, again)
		}
		return nil, op.ErrRefreshInvalid
	}
	rt.Revoked = true
	return rt, nil
}

// findRefresh 按哈希取 refresh。查不到返回 op.ErrRefreshInvalid; 查询出错返回那个错误。
func (r *GrantStore) findRefresh(ctx context.Context, hash string) (*op.RefreshToken, error) {
	var rt op.RefreshToken
	err := r.db.WithContext(ctx).Where("token_hash = ?", hash).First(&rt).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, op.ErrRefreshInvalid
	}
	if err != nil {
		return nil, err
	}
	return &rt, nil
}

// refreshReplayed 已吊销的 refresh 又出现: 撤销整个令牌家族, 记安全事件。
func (r *GrantStore) refreshReplayed(ctx context.Context, rt *op.RefreshToken) error {
	revoked, err := r.RevokeFamily(ctx, rt.FamilyID)
	if err != nil {
		return err
	}
	slog.WarnContext(ctx, "检测到 refresh token 重放, 已撤销整个令牌家族",
		"client_id", rt.ClientID, "revoked_count", revoked)
	return op.ErrRefreshReplayed
}

// RevokeFamily 撤销一个令牌家族中所有仍然有效的 refresh token, 返回撤销条数。
//
// ⚠️ 撤销不到已签发的 access_token —— 它是自包含的 JWT, 下游靠公钥离线验签,
// akasha 没有机会介入。这是 JWT 型 OP 的固有限制: 泄漏后的封堵窗口等于
// access_token 的 TTL (当前 1 小时)。缩短 TTL 或引入 introspection 才能收窄,
// 两者各有代价, 当前接受这个窗口。
func (r *GrantStore) RevokeFamily(ctx context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	res := r.db.WithContext(ctx).Model(&op.RefreshToken{}).
		Where("family_id = ? AND revoked = 0", familyID).
		Update("revoked", true)
	return res.RowsAffected, res.Error
}

// ExpireGrant 让 (用户, client, 资源) 仍有效的 refresh 与未兑换的授权码立即过期 (契约见 op.GrantStore)。
//
// 过期时刻截到秒: 列只存到秒, 带小数写进去会被进位成下一秒, 那一秒里凭证还算有效。
// 过期的行照常由 op.Janitor 在保留期后清掉。
func (r *GrantStore) ExpireGrant(ctx context.Context, userID int64, clientID, resource string, now time.Time) (int64, error) {
	at := now.Truncate(time.Second)
	refresh := r.db.WithContext(ctx).Model(&op.RefreshToken{}).
		Where("user_id = ? AND client_id = ? AND revoked = 0 AND expires_at > ?", userID, clientID, at)
	res := whereResource(refresh, resource).Update("expires_at", at)
	if res.Error != nil {
		return 0, res.Error
	}
	codes := r.db.WithContext(ctx).Model(&op.AuthCode{}).
		Where("user_id = ? AND client_id = ? AND consumed = 0 AND expires_at > ?", userID, clientID, at)
	if err := whereResource(codes, resource).Update("expires_at", at).Error; err != nil {
		return 0, err
	}
	return res.RowsAffected, nil
}

// RevokeRefreshFamily 撤销接口用 (契约见 op.GrantStore)。
func (r *GrantStore) RevokeRefreshFamily(ctx context.Context, token string, verify func(*op.RefreshToken) error, now time.Time) (*op.RefreshToken, int64, error) {
	rt, err := r.findRefresh(ctx, op.HashOpaque(token))
	if err != nil {
		return nil, 0, err
	}
	if err := verify(rt); err != nil {
		return nil, 0, err
	}
	at := now.Truncate(time.Second)
	q := r.db.WithContext(ctx).Model(&op.RefreshToken{}).Where("revoked = 0 AND expires_at > ?", at)
	if rt.FamilyID != "" {
		q = q.Where("family_id = ?", rt.FamilyID)
	} else {
		// 没有家族标识的老记录: 只动它自己, 不波及别的同样没有标识的行
		q = q.Where("token_hash = ?", rt.TokenHash)
	}
	res := q.Update("expires_at", at)
	return rt, res.RowsAffected, res.Error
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
func (r *GrantStore) RecordPairwiseSub(ctx context.Context, clientID, sub string, userID int64) error {
	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{DoNothing: true}).
		Create(&op.PairwiseSubRecord{ClientID: clientID, Sub: sub, UserID: userID}).Error
}

// LookupPairwiseSub 由 (client_id, sub) 反查 user_id; 查不到返回 0。
func (r *GrantStore) LookupPairwiseSub(ctx context.Context, clientID, sub string) (int64, error) {
	var rec op.PairwiseSubRecord
	err := r.db.WithContext(ctx).
		Where("client_id = ? AND sub = ?", clientID, sub).First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return rec.UserID, nil
}

// PurgeExpired 删除早已过期的一次性凭证, 返回两表各删了多少行。
//
// ⚠️ 这是本仓唯一的 DELETE。WHERE 写错的后果不是报错, 而是【把还在用的
// refresh token 删掉】—— 所有用户在下次刷新时被静默登出, 且无从追溯。
// 所以判据写得保守: 只删【已经过了保留期】的行, now 由调用方传入以便测试。
//
// 两条 DELETE 不放在一个事务里: 它们互不相关, 前者成功后者失败也没有一致性
// 问题, 下一轮会把剩下的清掉。
func (r *GrantStore) PurgeExpired(ctx context.Context, now time.Time) (codes, refreshes int64, err error) {
	res := r.db.WithContext(ctx).
		Where("expires_at < ?", now.Add(-op.AuthCodeRetention)).
		Delete(&op.AuthCode{})
	if res.Error != nil {
		return 0, 0, res.Error
	}
	codes = res.RowsAffected

	res = r.db.WithContext(ctx).
		Where("expires_at < ?", now.Add(-op.RefreshRetention)).
		Delete(&op.RefreshToken{})
	if res.Error != nil {
		return codes, 0, res.Error
	}
	return codes, res.RowsAffected, nil
}
