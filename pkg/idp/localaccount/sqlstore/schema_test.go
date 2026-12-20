package sqlstore_test

import (
	"regexp"
	"slices"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/sqlschema"
)

// frozen 已发布的建表步骤的 Checksum (按方言)。⛔ 已有的行不许改: 改表结构只追加新的一步, 并在这里追加它的值。
var frozen = map[string]map[string]string{
	"sqlite": {"localaccount/1": "61971af4b409c9acbe9b035de4673288b7f44dc280cabb6f1d86215587a25e34"},
	"mysql":  {"localaccount/1": "c9de3fe0c88c9612bb78492eb6bb048265a41501d1b30fbceed4776910eeb682"},
}

var dialects = []sqlstore.Dialect{sqlstore.SQLite, sqlstore.MySQL}

func TestMigrations_已发布的步骤逐字节不变(t *testing.T) {
	for _, d := range dialects {
		for _, v := range sqlschema.FrozenViolations(d.Migrations(), frozen[d.Name()]) {
			t.Errorf("%s: %s", d.Name(), v)
		}
	}
}

// 阳性对照: 冻结的核对对「改了一个字节」判红 (否则上面那条是摆设)。
func TestMigrations_已发布的步骤逐字节不变_阳性对照(t *testing.T) {
	steps := sqlstore.MySQL.Migrations()
	last := len(steps[0].Statements) - 2
	steps[0].Statements[last] = steps[0].Statements[last][:len(steps[0].Statements[last])-1] + "X"
	if v := sqlschema.FrozenViolations(steps, frozen["mysql"]); len(v) != 1 {
		t.Errorf("改了一个字节没被报出来: %v", v)
	}
	// Migrations 交出去的是副本: 调用方改它不影响下一次
	if v := sqlschema.FrozenViolations(sqlstore.MySQL.Migrations(), frozen["mysql"]); len(v) != 0 {
		t.Errorf("改副本改到了方言自己的步骤: %v", v)
	}
}

func TestMigrations_形状(t *testing.T) {
	for _, d := range dialects {
		if err := sqlschema.Validate(sqlstore.Component, d.Migrations()); err != nil {
			t.Errorf("%s: %v", d.Name(), err)
		}
	}
}

var createTable = regexp.MustCompile(`(?m)^CREATE TABLE (?:IF NOT EXISTS )?([a-z_]+)`)

// 两种方言建的表一一对应, 步骤数与说明相同 (应用换数据库时迁移的步数对得上)。
func TestMigrations_两种方言一一对应(t *testing.T) {
	a, b := sqlstore.SQLite.Migrations(), sqlstore.MySQL.Migrations()
	if len(a) != len(b) {
		t.Fatalf("步数 %d / %d", len(a), len(b))
	}
	tables := func(s sqlschema.Step) []string {
		var out []string
		for _, st := range s.Statements {
			for _, m := range createTable.FindAllStringSubmatch(st, -1) {
				out = append(out, m[1])
			}
		}
		slices.Sort(out)
		return out
	}
	for i := range a {
		if a[i].Name != b[i].Name || !slices.Equal(tables(a[i]), tables(b[i])) {
			t.Errorf("第 %d 步: %q %v / %q %v", i+1, a[i].Name, tables(a[i]), b[i].Name, tables(b[i]))
		}
	}
	if got := tables(a[0]); !slices.Contains(got, sqlschema.VersionTable) || len(got) != 7 {
		t.Errorf("第 1 步建的表 %v", got)
	}
}

func TestNewStore_参数(t *testing.T) {
	if _, err := sqlstore.NewStore(nil, sqlstore.SQLite); err == nil {
		t.Error("连接为 nil 时构造成功了")
	}
	if sqlstore.SQLite.Name() != "sqlite" || sqlstore.MySQL.Name() != "mysql" {
		t.Error("方言名不对")
	}
	if err := sqlstore.CheckSchema(t.Context(), nil, sqlstore.Dialect{}); err == nil {
		t.Error("方言为零值时 CheckSchema 没报错")
	}
}
