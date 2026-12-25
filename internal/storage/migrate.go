package storage

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/database"
	"gorm.io/gorm"
)

// # 表结构迁移
//
// 表结构的出处是 migrations/ 下带版本号的 SQL 文件, 编进程序, 由 goose 执行并把版本
// 登记在库里的 goose_db_version 表。执行是人工动作 (akasha migrate up); 服务启动时
// 只核对版本 (CheckSchemaVersion), 不改表结构。
//
// 写新迁移的规矩:
//   - 每个文件只放一条结构变更语句。MySQL / TiDB 的 DDL 会隐式提交, 包进事务也回滚
//     不了; 一条一个文件, 中途失败时停在哪一个版本是确定的
//   - 加列一律允许为空 (或带默认值): 回退到旧版本程序时, 旧代码不写这一列也能插入
//   - 不写 Down: 回退靠换回旧镜像 (旧代码不读新列), 不靠删列

//go:embed migrations/*.sql
var migrationFiles embed.FS

// versionTable 记录已执行版本的表 (goose 的默认表名)。
const versionTable = goose.DefaultTablename

// ErrSchemaBehind 数据库的表结构版本低于程序需要的版本。
var ErrSchemaBehind = errors.New("数据库表结构版本低于程序需要的版本")

// MigrationStatus 一个迁移文件的状态。
type MigrationStatus struct {
	Version int64
	Name    string // 文件名
	Applied bool
}

// newMigrationProvider 用编进程序的迁移文件构造 goose 的执行器。构造本身不访问数据库。
func newMigrationProvider(db *gorm.DB, extra ...goose.ProviderOption) (*goose.Provider, error) {
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("取底层连接池失败: %w", err)
	}
	files, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		return nil, err
	}
	opts := []goose.ProviderOption{
		// 只认本包编进来的文件, 不认任何全局注册的 Go 迁移
		goose.WithDisableGlobalRegistry(true),
		// DDL 不放进事务 (见上): 语句成功后再单独登记版本
		goose.WithIsolateDDL(true),
	}
	return goose.NewProvider(goose.DialectMySQL, sqlDB, files, append(opts, extra...)...)
}

// RequiredSchemaVersion 程序需要的表结构版本 = 编进程序的最新迁移的版本号。
func RequiredSchemaVersion(db *gorm.DB) (int64, error) {
	p, err := newMigrationProvider(db)
	if err != nil {
		return 0, err
	}
	sources := p.ListSources()
	return sources[len(sources)-1].Version, nil
}

// SchemaVersion 数据库当前的表结构版本。只读: 版本表不存在时返回 0, 不去建它。
func SchemaVersion(ctx context.Context, db *gorm.DB) (int64, error) {
	store, sqlDB, exists, err := openVersionStore(ctx, db)
	if err != nil || !exists {
		return 0, err
	}
	v, err := store.GetLatestVersion(ctx, sqlDB)
	if errors.Is(err, database.ErrVersionNotFound) {
		return 0, nil // 表在但没有任何记录
	}
	if err != nil {
		return 0, fmt.Errorf("读取表结构版本失败: %w", err)
	}
	return v, nil
}

// CheckSchemaVersion 启动前核对: 数据库版本低于程序需要的版本时返回 ErrSchemaBehind。
//
// 高于则放行: 回退到旧镜像时库比程序新是正常情况 —— 迁移只加允许为空的列,
// 旧代码不读它们也照常工作。
func CheckSchemaVersion(ctx context.Context, db *gorm.DB) error {
	required, err := RequiredSchemaVersion(db)
	if err != nil {
		return err
	}
	current, err := SchemaVersion(ctx, db)
	if err != nil {
		return err
	}
	if current < required {
		return fmt.Errorf("%w: 库里是 %d, 程序需要 %d。先执行 akasha migrate up", ErrSchemaBehind, current, required)
	}
	return nil
}

// MigrationStatuses 每个迁移文件是否已在这个库上执行过。只读: 不建版本表。
func MigrationStatuses(ctx context.Context, db *gorm.DB) ([]MigrationStatus, error) {
	p, err := newMigrationProvider(db)
	if err != nil {
		return nil, err
	}
	store, sqlDB, exists, err := openVersionStore(ctx, db)
	if err != nil {
		return nil, err
	}
	applied := map[int64]bool{}
	if exists {
		rows, err := store.ListMigrations(ctx, sqlDB)
		if err != nil {
			return nil, fmt.Errorf("读取已执行的迁移失败: %w", err)
		}
		// 按登记顺序倒序返回; 同一版本只看最新的那条
		seen := map[int64]bool{}
		for _, r := range rows {
			if !seen[r.Version] {
				seen[r.Version] = true
				applied[r.Version] = r.IsApplied
			}
		}
	}
	var out []MigrationStatus
	for _, s := range p.ListSources() {
		out = append(out, MigrationStatus{Version: s.Version, Name: path.Base(s.Path), Applied: applied[s.Version]})
	}
	return out, nil
}

// ErrCollation 库的排序规则不区分大小写。
var ErrCollation = errors.New("库的默认排序规则要区分大小写")

// checkCollation 建表之前核对: 表不另写排序规则, 跟着库的默认。上游的用户编号与 client_id 区分大小写, 而 MySQL 8 默认的
// 不区分: 只差大小写的两个上游身份会登进同一个账号, 只差大小写的两个客户端会共用同意记录。TiDB 默认区分。
//
// 只在空库上核对: 已经建了表的库, 改库的默认不影响那些表。
func checkCollation(ctx context.Context, db *gorm.DB) error {
	var collation string
	// 不用 @@collation_database: TiDB 上它是连接建立时的值, 库改过之后不跟着变
	if err := db.WithContext(ctx).Raw("SELECT default_collation_name FROM information_schema.schemata WHERE schema_name = DATABASE()").
		Scan(&collation).Error; err != nil {
		return fmt.Errorf("读取库的排序规则失败: %w", err)
	}
	if caseSensitive(collation) {
		return nil
	}
	return fmt.Errorf("%w, 现在是 %s。库还是空的: 执行 ALTER DATABASE 库名 COLLATE utf8mb4_bin 之后再来一次", ErrCollation, collation)
}

// caseSensitive 按名字判断排序规则区不区分大小写。_cs 不一定在末尾 (utf8mb4_ja_0900_as_cs_ks); 只找 _cs_ 又会认错捷克语的
// (utf8mb4_cs_0900_ai_ci, 不区分)。
func caseSensitive(collation string) bool {
	return strings.HasSuffix(collation, "_bin") || strings.HasSuffix(collation, "_cs") || strings.Contains(collation, "_as_cs_")
}

// MigrateUp 依次执行全部未执行的迁移, 返回本次执行了哪些。已全部执行时什么都不做。
// 空库的排序规则不区分大小写时返回 ErrCollation, 什么都不建。
func MigrateUp(ctx context.Context, db *gorm.DB) ([]MigrationStatus, error) {
	p, err := newMigrationProvider(db)
	if err != nil {
		return nil, err
	}
	current, err := SchemaVersion(ctx, db)
	if err != nil {
		return nil, err
	}
	if current == 0 {
		if err := checkCollation(ctx, db); err != nil {
			return nil, err
		}
	}
	results, err := p.Up(ctx)
	var out []MigrationStatus
	for _, r := range results {
		out = append(out, MigrationStatus{Version: r.Source.Version, Name: path.Base(r.Source.Path), Applied: true})
	}
	// 中途失败时, 已经成功的那几个也照样返回 (goose 把它们放在 PartialError 里)
	var partial *goose.PartialError
	if errors.As(err, &partial) {
		for _, r := range partial.Applied {
			out = append(out, MigrationStatus{Version: r.Source.Version, Name: path.Base(r.Source.Path), Applied: true})
		}
	}
	return out, err
}

// openVersionStore 取 goose 的版本表访问器, 并查版本表在不在 (不在时不建)。
func openVersionStore(ctx context.Context, db *gorm.DB) (database.Store, database.DBTxConn, bool, error) {
	sqlDB, err := db.DB()
	if err != nil {
		return nil, nil, false, fmt.Errorf("取底层连接池失败: %w", err)
	}
	store, err := database.NewStore(database.DialectMySQL, versionTable)
	if err != nil {
		return nil, nil, false, err
	}
	ext, ok := store.(interface {
		TableExists(context.Context, database.DBTxConn) (bool, error)
	})
	if !ok {
		return nil, nil, false, errors.New("版本表访问器不支持查询表是否存在")
	}
	exists, err := ext.TableExists(ctx, sqlDB)
	if err != nil {
		return nil, nil, false, fmt.Errorf("查询版本表失败: %w", err)
	}
	return store, sqlDB, exists, nil
}
