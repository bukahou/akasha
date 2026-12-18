package storage

import (
	"context"
	"errors"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// AccountStore 账号存储 (account.Store) 的实现: users + federated_identities 两表访问。
type AccountStore struct {
	db *gorm.DB
}

func NewAccountStore(db *gorm.DB) *AccountStore {
	return &AccountStore{db: db}
}

var _ account.Store = (*AccountStore)(nil)

// ---- users ----

// GetUserByID 编号不是本服务给出的格式时按查不到处理 (nil 与 nil)。
func (r *AccountStore) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	n, ok := rowUserID(id)
	if !ok {
		return nil, nil
	}
	return r.firstUser(ctx, "id = ?", n)
}

// 这里也【故意没有】非事务的 InsertUser / InsertIdentity ——
// 建号必须走 CreateUserWithIdentity, 单独插入会重新制造孤儿 user 行。
//
// 这里【故意没有】GetUserByEmail —— 本服务不做邮箱认亲, 它没有用途。
// 不留作"以后可能有用": 一个现成的按邮箱查用户的方法, 就是在给恢复邮箱认亲留门。
// email 在本表是参考信息, 不是身份键。

func (r *AccountStore) ExistsUsername(ctx context.Context, username string) (bool, error) {
	var n int64
	err := r.db.WithContext(ctx).Model(&userRow{}).Where("username = ?", username).Count(&n).Error
	return n > 0, err
}

// CreateUserWithIdentity 在【一个事务里】建号并建立上游身份关联。
//
// # 为什么必须是事务
//
// 若是两次独立调用: 并发首登时两个请求都查不到 identity → 都建 user →
// 第二个建 identity 撞唯一索引失败, 而【第一个的 users 行已经落库】——
// 留下一条占着 username、却没有任何 identity 指向它的孤儿记录, 而且下次
// 同一个上游身份登录还会再建一条新的。唯一索引挡住了重复关联, 挡不住这个。
//
// 事务让这两步同生共死: identity 建不成, user 也不留。
//
// 新账号的状态由 u.Enabled 映射 (库建号时是能用的 → statusActive)。
func (r *AccountStore) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		userTx := tx
		if u.Email == "" {
			userTx = tx.Omit("email")
		}
		user, err := userRowFrom(u)
		if err != nil {
			return err
		}
		if err := userTx.Create(&user).Error; err != nil {
			return err
		}
		// 主键由上一步填回, 关联行才知道该指向谁
		u.ID = userIDOf(user.ID)
		fi.UserID = u.ID
		idTx := tx
		if fi.Email == "" {
			idTx = tx.Omit("email")
		}
		identity, err := identityRowFrom(fi)
		if err != nil {
			return err
		}
		if err := idTx.Create(&identity).Error; err != nil {
			return err
		}
		fi.ID, fi.CreatedAt = identity.ID, identity.CreatedAt
		return nil
	})
}

// UpdateProfile 用 p 覆盖用户的资料 (邮箱、是否验证、名字、头像); 用户名与状态不动。
// 邮箱为空时存 NULL, 与建号时一致。编号不是本服务给出的格式时返回 errInvalidUserID, 什么都不写。
func (r *AccountStore) UpdateProfile(ctx context.Context, user account.UserID, p account.Profile) error {
	userID, ok := rowUserID(user)
	if !ok {
		return errInvalidUserID
	}
	var email any = p.Email
	if p.Email == "" {
		email = nil
	}
	return r.db.WithContext(ctx).Model(&userRow{}).Where("id = ?", userID).Updates(map[string]any{
		"email":          email,
		"email_verified": p.EmailVerified,
		"name":           p.Name,
		"avatar_url":     p.AvatarURL,
	}).Error
}

func (r *AccountStore) firstUser(ctx context.Context, query string, args ...any) (*account.User, error) {
	var row userRow
	err := r.db.WithContext(ctx).Where(query, args...).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return row.toUser(), nil
}

// ---- federated_identities ----

func (r *AccountStore) GetIdentity(ctx context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	var row federatedIdentityRow
	err := r.db.WithContext(ctx).
		Where("provider = ? AND subject = ?", provider, subject).
		First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return row.toIdentity(), nil
}
