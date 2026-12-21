package sqlstore_test

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"
)

// frozen 已发布的建表步骤的 Checksum (按方言)。⛔ 已有的行不许改: 改表结构只追加新的一步, 并在这里追加它的值。
var frozen = map[string]map[string]string{
	"sqlite": {
		"records/1":  "cf92131a63759e04c592376b5b64e7c7cd88c8b2f8e30fcc2c7f438bce27d7a2",
		"records/2":  "7c9a6d253695b410524ac6392b3d49ba0e97a5f0be1b6a8a2297cac677f4a0d3",
		"accounts/1": "1dfdc3790d915a0f2f19e335e241414660fd45dadcda42650c5fdb2fad5a4994",
	},
	"mysql": {
		"records/1":  "9406c888c35c07a7bcb265a95a2de14eb9c9a5963110ace8f0f513b40d9c8956",
		"records/2":  "61aa080eb128784e840ada626c6dfd4c56e995ae6fd9866f78acb7028e104693",
		"accounts/1": "c169c2a798699f67a4a57e6c8f5cfe76ed32b00937df73580f92f010b6d36c29",
	},
}

// publishedSQLiteSchemas 早先发布的两段 SQLite 建表语句的 SHA-256: 它们原样成为第 1 步, 已建好表的应用只补登版本。
var publishedSQLiteSchemas = map[sqlstore.Component]string{
	sqlstore.ComponentRecords:  "ba0a71c43b2f31eafdfb0ccd6c8cf279b9630059aaaa685d2fae3578796dd63d",
	sqlstore.ComponentAccounts: "09622c06c979d0399420c82c6f357f20d5388ebd61107151c73399f6d969f71b",
}

var (
	dialects   = []sqlstore.Dialect{sqlstore.SQLite, sqlstore.MySQL}
	components = []sqlstore.Component{sqlstore.ComponentRecords, sqlstore.ComponentAccounts}
)

func TestMigrations_已发布的步骤逐字节不变(t *testing.T) {
	for _, d := range dialects {
		var all []sqlschema.Step
		for _, c := range components {
			all = append(all, d.Migrations(c)...)
		}
		for _, v := range sqlschema.FrozenViolations(all, frozen[d.Name()]) {
			t.Errorf("%s: %s", d.Name(), v)
		}
	}
}

// 阳性对照: 改一个已发布步骤的一个字节, 冻结的核对要判红。
func TestMigrations_已发布的步骤逐字节不变_阳性对照(t *testing.T) {
	steps := sqlstore.SQLite.Migrations(sqlstore.ComponentRecords)[:1]
	steps[0].Statements[1] = strings.Replace(steps[0].Statements[1], "client_id", "client_iD", 1)
	if v := sqlschema.FrozenViolations(steps, map[string]string{"records/1": frozen["sqlite"]["records/1"]}); len(v) != 1 {
		t.Errorf("改了一个字节没被报出来: %v", v)
	}
}

func TestMigrations_形状(t *testing.T) {
	for _, d := range dialects {
		for _, c := range components {
			if err := sqlschema.Validate(string(c), d.Migrations(c)); err != nil {
				t.Errorf("%s %s: %v", d.Name(), c, err)
			}
		}
	}
	if steps := sqlstore.SQLite.Migrations("nope"); steps != nil {
		t.Errorf("不认识的组: %v", steps)
	}
}

// 原来的完整建表语句 (字节不变) 是 SQLite 第 1 步的建表部分; RecordsSchema / AccountsSchema 照旧交回它。
func TestMigrations_SQLite第1步就是原来的建表语句(t *testing.T) {
	schemas := map[sqlstore.Component]string{
		sqlstore.ComponentRecords:  sqlstore.SQLite.RecordsSchema(),
		sqlstore.ComponentAccounts: sqlstore.SQLite.AccountsSchema(),
	}
	for c, schema := range schemas {
		sum := sha256.Sum256([]byte(schema))
		if got := hex.EncodeToString(sum[:]); got != publishedSQLiteSchemas[c] {
			t.Errorf("%s: 早先发布的建表语句变了 (%s)", c, got)
		}
		if step := sqlstore.SQLite.Migrations(c)[0]; !slices.Contains(step.Statements, schema) {
			t.Errorf("%s: 第 1 步不含原来的建表语句", c)
		}
	}
}

var createTable = func(stmts []string) []string {
	var out []string
	for _, st := range stmts {
		for _, line := range strings.Split(st, "\n") {
			if rest, ok := strings.CutPrefix(line, "CREATE TABLE "); ok {
				out = append(out, strings.Fields(strings.TrimPrefix(rest, "IF NOT EXISTS "))[0])
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestMigrations_两种方言一一对应(t *testing.T) {
	for _, c := range components {
		a, b := sqlstore.SQLite.Migrations(c), sqlstore.MySQL.Migrations(c)
		if len(a) != len(b) {
			t.Fatalf("%s: 步数 %d / %d", c, len(a), len(b))
		}
		for i := range a {
			if a[i].Name != b[i].Name || !slices.Equal(createTable(a[i].Statements), createTable(b[i].Statements)) {
				t.Errorf("%s 第 %d 步: %v / %v", c, i+1, createTable(a[i].Statements), createTable(b[i].Statements))
			}
		}
	}
}

func TestAdoptExistingSchema(t *testing.T) {
	stmts, err := sqlstore.SQLite.AdoptExistingSchema(sqlstore.ComponentRecords)
	if err != nil || len(stmts) != 2 || stmts[1] != sqlschema.RecordVersion("records", 1) ||
		!strings.HasPrefix(stmts[0], "CREATE TABLE IF NOT EXISTS idp_schema_versions") {
		t.Errorf("补登版本: %q (%v)", stmts, err)
	}
	if _, err := sqlstore.SQLite.AdoptExistingSchema("nope"); err == nil {
		t.Error("不认识的组没报错")
	}
	if _, err := (sqlstore.Dialect{}).AdoptExistingSchema(sqlstore.ComponentRecords); err == nil {
		t.Error("零值方言没报错")
	}
}

func TestCheckSchema_参数(t *testing.T) {
	ctx := t.Context()
	if err := sqlstore.CheckSchema(ctx, nil, sqlstore.Dialect{}, sqlstore.ComponentRecords); err == nil {
		t.Error("零值方言没报错")
	}
	if err := sqlstore.CheckSchema(ctx, nil, sqlstore.SQLite); err == nil {
		t.Error("没给组没报错")
	}
	if err := sqlstore.CheckSchema(ctx, nil, sqlstore.SQLite, "nope"); err == nil {
		t.Error("不认识的组没报错")
	}
}
