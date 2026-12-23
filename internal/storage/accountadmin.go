package storage

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// # 运维对账号的操作
//
// 按请求删除一个账号 (隐私政策承诺的那一项), 以及删除前按邮箱找到它。
// 只给 akasha account 子命令用: 登录、签发等路径不经过这里 —— 按邮箱查用户
// 不能成为身份裁决的一部分 (见 account.Store 里关于邮箱的说明)。

// ErrUserNotFound 按表内主键找不到这个账号。
var ErrUserNotFound = errors.New("账号不存在")

// userDataTables 带 user_id 列、要随账号一起删掉的表 (users 自己除外), 删除的先后即此顺序:
// 授权码 → refresh → 同意 → 反查映射, 与撤销、兑换锁表的先后相同 (见 op.GrantRecords), 反过来会互相死锁。
//
// 这张清单以迁移文件为准: 测试拿迁移到最新的库的 information_schema 比对,
// 哪张表新加了 user_id 列而这里没列, 测试就会红 —— 删账号漏一张表, 那张表里这个人的
// 数据就留下了, 而且没有任何症状。
var userDataTables = []string{
	"federated_identities", // 上游身份关联
	"auth_codes",           // 授权码 (含已过期、已消费的)
	"refresh_tokens",       // refresh 令牌 (同上)
	"consents",             // 同意记录
	"pairwise_subs",        // /userinfo 的反查映射
}

// usersTable 账号本身所在的表。
const usersTable = "users"

// TableRows 一张表里属于这个账号的行数。
type TableRows struct {
	Table string
	Rows  int64
}

// AccountSummary 按邮箱找账号时列出的内容 (给运维核对是不是要删的那一个)。
type AccountSummary struct {
	ID        int64
	Status    string
	CreatedAt time.Time
	// Providers 关联的上游 (google 等)
	Providers []string
}

// AccountAdmin 运维对账号的操作。
type AccountAdmin struct {
	db *gorm.DB
}

func NewAccountAdmin(db *gorm.DB) *AccountAdmin { return &AccountAdmin{db: db} }

// FindByEmail 只读: 邮箱等于 email 的账号。邮箱不是身份键 (不同上游的两个账号可以相同),
// 所以可能有多个, 也可能一个都没有。不分大小写: 本人来信写的大小写, 常与上游给的不同,
// 查不到会被当成「没有这个人」。这里只是列出来给人核对, 多列出一个不要紧。
func (a *AccountAdmin) FindByEmail(ctx context.Context, email string) ([]AccountSummary, error) {
	var users []userRow
	if err := a.db.WithContext(ctx).Where("LOWER(email) = LOWER(?)", email).Order("id").Find(&users).Error; err != nil {
		return nil, err
	}
	out := make([]AccountSummary, 0, len(users))
	for _, u := range users {
		var providers []string
		if err := a.db.WithContext(ctx).Model(&federatedIdentityRow{}).Where("user_id = ?", u.ID).
			Order("provider").Pluck("provider", &providers).Error; err != nil {
			return nil, err
		}
		out = append(out, AccountSummary{ID: u.ID, Status: u.Status, CreatedAt: u.CreatedAt, Providers: providers})
	}
	return out, nil
}

// CountUserData 只读: 这个账号在各表里有多少行 (删除前预览), users 在最前。
// 账号不存在返回 ErrUserNotFound。
func (a *AccountAdmin) CountUserData(ctx context.Context, userID int64) ([]TableRows, error) {
	db := a.db.WithContext(ctx)
	if err := requireUser(db, userID); err != nil {
		return nil, err
	}
	out := []TableRows{{Table: usersTable, Rows: 1}}
	for _, table := range userDataTables {
		var n int64
		if err := db.Table(table).Where("user_id = ?", userID).Count(&n).Error; err != nil {
			return nil, fmt.Errorf("统计 %s 失败: %w", table, err)
		}
		out = append(out, TableRows{Table: table, Rows: n})
	}
	return out, nil
}

// DeleteUser 在一个事务里删掉这个账号的全部数据: userDataTables 里各表属于它的行, 最后是
// users 那一行。返回各表删掉的行数 (users 在最前)。任何一步失败整个事务回滚, 什么都不删。
// 账号不存在返回 ErrUserNotFound。
//
// 删掉之后同一个上游账号再登录, 会按同样的算法得到同样的 internal_id —— 于是各应用里
// 的 sub 也与删除前相同, 只是 akasha 这边重新建号。
func (a *AccountAdmin) DeleteUser(ctx context.Context, userID int64) ([]TableRows, error) {
	var out []TableRows
	err := inTx(ctx, a.db, func(tx *gorm.DB) error {
		if err := requireUser(tx, userID); err != nil {
			return err
		}
		out = out[:0]
		for _, table := range userDataTables {
			res := tx.Exec("DELETE FROM ? WHERE user_id = ?", clause.Table{Name: table}, userID)
			if res.Error != nil {
				return fmt.Errorf("删除 %s 失败: %w", table, res.Error)
			}
			out = append(out, TableRows{Table: table, Rows: res.RowsAffected})
		}
		res := tx.Where("id = ?", userID).Delete(&userRow{})
		if res.Error != nil {
			return fmt.Errorf("删除 %s 失败: %w", usersTable, res.Error)
		}
		if res.RowsAffected != 1 {
			// 同一时刻另一个删除抢先删掉了它: 回滚, 由调用方重新查看
			return ErrUserNotFound
		}
		out = append([]TableRows{{Table: usersTable, Rows: res.RowsAffected}}, out...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// requireUser 账号存在才继续。
func requireUser(db *gorm.DB, userID int64) error {
	var n int64
	if err := db.Model(&userRow{}).Where("id = ?", userID).Count(&n).Error; err != nil {
		return err
	}
	if n == 0 {
		return ErrUserNotFound
	}
	return nil
}
