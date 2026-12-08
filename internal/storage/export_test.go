package storage

import (
	"context"

	"github.com/pressly/goose/v3"
	"gorm.io/gorm"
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
