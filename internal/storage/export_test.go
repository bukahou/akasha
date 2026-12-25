package storage

import (
	"context"

	"github.com/pressly/goose/v3"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// CreateTablesWithoutVersioning 执行到 upTo 为止的迁移, 但不建版本表、不登记版本:
// 造出"表已经在、却从没登记过版本"的库 —— 引入迁移之前就在用的库就是这样。
func CreateTablesWithoutVersioning(ctx context.Context, db *gorm.DB, upTo int64) error {
	all, err := newMigrationProvider(db)
	if err != nil {
		return err
	}
	var later []int64
	for _, s := range all.ListSources() {
		if s.Version > upTo {
			later = append(later, s.Version)
		}
	}
	// 关掉版本登记时 goose 会执行全部迁移, 所以把更晚的版本排除在外
	p, err := newMigrationProvider(db, goose.WithDisableVersioning(true), goose.WithExcludeVersions(later))
	if err != nil {
		return err
	}
	_, err = p.Up(ctx)
	return err
}

// MigrateUpTo 依次执行到 version 为止 (含) 的迁移, 并登记版本。
func MigrateUpTo(ctx context.Context, db *gorm.DB, version int64) error {
	p, err := newMigrationProvider(db)
	if err != nil {
		return err
	}
	_, err = p.UpTo(ctx, version)
	return err
}

// CaseSensitive 见 caseSensitive。
var CaseSensitive = caseSensitive

// ServiceReadTimeout 见 serviceReadTimeout。
const ServiceReadTimeout = serviceReadTimeout

// UserDataTables 删账号时随账号一起删的表 (users 自己除外), 测试拿它与库结构比对。
var UserDataTables = userDataTables

// UsersTable 账号本身所在的表。
const UsersTable = usersTable

// FirstUser 按条件取一个用户 (测试从库里重新读, 不信内存里的对象)。
func (r *AccountStore) FirstUser(ctx context.Context, query string, args ...any) (*account.User, error) {
	return r.firstUser(ctx, query, args...)
}

// 表的行类型: 测试直接对表做准备、清理与核对时用 (库的记录类型不带表名与列名)。
type (
	AuthCodeRow     = authCodeRow
	RefreshTokenRow = refreshTokenRow
	PairwiseSubRow  = pairwiseSubRow
	ConsentRow      = consentRow
)

// users.status 的取值。
const (
	StatusActive = statusActive
	StatusBanned = statusBanned
)

// ErrInvalidUserID 库传来的用户编号不是本服务给出的格式。
var ErrInvalidUserID = errInvalidUserID
