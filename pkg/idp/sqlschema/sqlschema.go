// Package sqlschema 编号的建表步骤与版本表 idp_schema_versions: 库里两个 database/sql 实现 (store/sqlstore、
// localaccount/sqlstore) 共用的那一部分。
//
// 库不建表、不迁移。每个实现按方言给出一组编号的、只增不改的步骤 (Step); 应用把它们放进自己的迁移工具按顺序执行,
// 启动时用实现给的 CheckSchema (内部调 Check) 核对库里的版本够不够, 不够就拒绝启动。库升级要改表时追加新的一步,
// 已发布的步骤逐字节不变 (各实现的测试里冻结了每一步的 Checksum)。
//
// 每一步的最后一句往版本表里登记 (组, 第几步)。版本表由每组的第 1 步建 (CREATE TABLE IF NOT EXISTS, 几组共用一张)。
//
// # 一步做到一半断掉
//
// SQLite 的 DDL 在事务里: 一步放在一个事务里执行, 断掉就什么都没留下, 再执行一次即可。
//
// MySQL 与 TiDB 的 DDL 不在事务里: 断掉时已执行的语句留在库里、版本没登记 (应用这时起不来: CheckSchema 不通过)。
// 修好原因之后二选一:
//
//   - 接着做: 从断掉的那一句起, 把这一步剩下的 Statements 依次执行完 (最后一句登记版本)。哪些执行过了, 看迁移工具报的是
//     第几句, 或对照 Statements 看库里已有哪些表。
//   - 撤掉重来: 用 DROP TABLE 删掉【这一步】已经建出的表 (它们还是空的), 再从头执行这一步。⛔ 更早的步骤建的表不能删, 里面有数据。
//     这一步如果还给已有的表加了列或索引, 先撤掉它们 (ALTER TABLE 表 DROP INDEX 名字、DROP COLUMN 名字) —— 不撤的话重跑报重名。
//     库里现有的 MySQL / TiDB 步骤都只建新表, 没有这种语句。
package sqlschema

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// VersionTable 版本表的名字。
const VersionTable = "idp_schema_versions"

// Step 一个建表步骤。
type Step struct {
	// Component 哪一组表 (如 records、accounts、localaccount)
	Component string
	// Version 这一组的第几步: 从 1 起、连续
	Version int
	// Name 给人看的说明
	Name string
	// Statements 按顺序执行。MySQL / TiDB 一项恰好一条语句 (驱动默认不收一次多条); SQLite 的一项可以是一段
	// 含多条语句的脚本 (驱动一次执行)。最后一项是在版本表里登记这一步。
	Statements []string
}

// Checksum 这一步的 SHA-256 (十六进制): 覆盖组名、第几步、说明与每一项语句的每一个字节。
func (s Step) Checksum() string {
	h := sha256.New()
	for _, part := range append([]string{s.Component, strconv.Itoa(s.Version), s.Name}, s.Statements...) {
		h.Write([]byte(strconv.Itoa(len(part))))
		h.Write([]byte{0})
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CreatedTables 这一步建出的表的名字, 按先后 (不含版本表)。补登版本之前核对它们在不在、断掉之后撤掉重来时要用。
func (s Step) CreatedTables() []string {
	var out []string
	for _, st := range s.Statements {
		for _, m := range createTable.FindAllStringSubmatch(st, -1) {
			if m[1] != VersionTable {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// createTable 本仓的建表语句都是行首的 CREATE TABLE [IF NOT EXISTS] 名字。
var createTable = regexp.MustCompile(`(?m)^CREATE TABLE (?:IF NOT EXISTS )?([a-z0-9_]+)`)

// Script 各项连成一段脚本 (给收一段 SQL 文本的迁移工具; MySQL / TiDB 的连接要开多语句才能一次执行它)。
func (s Step) Script() string {
	var b strings.Builder
	for _, st := range s.Statements {
		b.WriteString(strings.TrimRight(strings.TrimSpace(st), ";"))
		b.WriteString(";\n\n")
	}
	return b.String()
}

// Flavor 版本表写法的种类 (SQLite 与 MySQL / TiDB)。
type Flavor int

const (
	// FlavorSQLite SQLite 3.35 起
	FlavorSQLite Flavor = iota + 1
	// FlavorMySQL MySQL 8.0 与 TiDB
	FlavorMySQL
)

// CreateVersionTable 建版本表的语句 (几组共用一张, 所以带 IF NOT EXISTS)。
func CreateVersionTable(f Flavor) string {
	switch f {
	case FlavorSQLite:
		return "CREATE TABLE IF NOT EXISTS idp_schema_versions (\n" +
			"  component TEXT    NOT NULL,\n" +
			"  version   INTEGER NOT NULL,\n" +
			"  PRIMARY KEY (component, version)\n" +
			")"
	case FlavorMySQL:
		return "CREATE TABLE IF NOT EXISTS idp_schema_versions (\n" +
			"  component VARCHAR(32) NOT NULL,\n" +
			"  version   INT         NOT NULL,\n" +
			"  PRIMARY KEY (component, version)\n" +
			") DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_bin"
	}
	panic("sqlschema: 不认识的版本表写法")
}

// componentName 组名只用小写字母与下划线 (它会原样写进登记语句)。
var componentName = regexp.MustCompile(`^[a-z_]{1,32}$`)

// RecordVersion 在版本表里登记 (组, 第几步) 的语句。组名与步数来自实现自己的常量, 不来自任何输入;
// 不合规则是编程错误 (panic)。两种方言写法相同。
func RecordVersion(component string, version int) string {
	if !componentName.MatchString(component) || version < 1 {
		panic("sqlschema: 组名或步数不合规则")
	}
	return "INSERT INTO idp_schema_versions (component, version) VALUES ('" + component + "', " + strconv.Itoa(version) + ")"
}

// ErrSchemaBehind 库里某组表的版本低于程序要求的。errors.As 取 *VersionError 看是哪一组、差多少。
var ErrSchemaBehind = errors.New("sqlschema: 表结构版本不够")

// VersionError 一组表的版本不够。
type VersionError struct {
	Component string
	// Have 库里从第 1 步起连续登记到第几步 (0 = 一步都没有)
	Have int
	// Want 程序要求至少到第几步
	Want int
}

func (e *VersionError) Error() string {
	return fmt.Sprintf("sqlschema: 表 %s 的版本是 %d, 程序要求至少 %d (先执行缺的建表步骤)", e.Component, e.Have, e.Want)
}

// Is 让 errors.Is(err, ErrSchemaBehind) 成立。
func (e *VersionError) Is(target error) bool { return target == ErrSchemaBehind }

// Check 读版本表, 核对每一组从第 1 步起连续登记到的步数不低于 want 里要求的。缺的组按 0 算。
// 版本表读不了 (没有这张表、连不上) 时返回包着原因的错误 (与「版本不够」区分开); 两种情况应用都该拒绝启动。
// 库里的版本比程序要求的还新时照样通过 (步骤只增不改, 新的步骤只加表与列)。
func Check(ctx context.Context, db *sql.DB, want map[string]int) error {
	if db == nil {
		return errors.New("sqlschema: 数据库连接为 nil")
	}
	rows, err := db.QueryContext(ctx, "SELECT component, version FROM idp_schema_versions")
	if err != nil {
		return fmt.Errorf("sqlschema: 读版本表: %w", err)
	}
	defer rows.Close()
	seen := map[string]map[int]bool{}
	for rows.Next() {
		var (
			c string
			v int
		)
		if err := rows.Scan(&c, &v); err != nil {
			return fmt.Errorf("sqlschema: 读版本表: %w", err)
		}
		if seen[c] == nil {
			seen[c] = map[int]bool{}
		}
		seen[c][v] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlschema: 读版本表: %w", err)
	}
	var errs []error
	for c, w := range want {
		have := 0
		for seen[c][have+1] {
			have++
		}
		if have < w {
			errs = append(errs, &VersionError{Component: c, Have: have, Want: w})
		}
	}
	return errors.Join(errs...)
}

// Validate 核对一组步骤的形状 (实现的测试用): 都属于 component、从 1 起连续、语句非空、最后一项是登记这一步。
func Validate(component string, steps []Step) error {
	for i, s := range steps {
		switch {
		case s.Component != component:
			return fmt.Errorf("第 %d 步属于 %q, 不是 %q", i+1, s.Component, component)
		case s.Version != i+1:
			return fmt.Errorf("第 %d 步的编号是 %d: 编号要从 1 起连续", i+1, s.Version)
		case len(s.Statements) == 0:
			return fmt.Errorf("第 %d 步没有语句", i+1)
		case s.Statements[len(s.Statements)-1] != RecordVersion(component, s.Version):
			return fmt.Errorf("第 %d 步的最后一句不是登记版本", i+1)
		}
		for j, st := range s.Statements {
			if strings.TrimSpace(st) == "" {
				return fmt.Errorf("第 %d 步的第 %d 项是空的", i+1, j+1)
			}
		}
	}
	return nil
}

// FrozenViolations 已发布步骤的冻结核对 (实现的测试用): frozen 是「组/第几步 → Checksum」。
// 报出: 已冻结的步骤改了或不见了、步骤没有冻结 (新加的步骤要把 Checksum 登记进 frozen)。
func FrozenViolations(steps []Step, frozen map[string]string) []string {
	var out []string
	present := map[string]bool{}
	for _, s := range steps {
		key := s.Component + "/" + strconv.Itoa(s.Version)
		present[key] = true
		want, ok := frozen[key]
		switch {
		case !ok:
			out = append(out, key+": 没有登记 Checksum (新步骤要登记; 已发布的步骤不许再改)")
		case want != s.Checksum():
			out = append(out, key+": 已发布的步骤被改了 (只许追加新的一步, 不许改旧的)")
		}
	}
	for key := range frozen {
		if !present[key] {
			out = append(out, key+": 已发布的步骤不见了")
		}
	}
	slices.Sort(out)
	return out
}
