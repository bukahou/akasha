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
		"records/1":   "cf92131a63759e04c592376b5b64e7c7cd88c8b2f8e30fcc2c7f438bce27d7a2",
		"records/2":   "dc7d763b3c42b84881ad2d8d03eae58610384dc80522e408dd72eb220e628904",
		"accounts/1":  "1dfdc3790d915a0f2f19e335e241414660fd45dadcda42650c5fdb2fad5a4994",
		"mcpaccess/1": "0e70f62a507ee937b83257c197437ca652023a98c1a8860709c38f41dca7b392",
	},
	"mysql": {
		"records/1":   "7e2b5b447b978f84bea83aa65c3290aafa5083a6c645882ee36db6b7b51ec4b3",
		"records/2":   "c3a21b694119bd02b0590f8a42c47019646eeab0c970434815afd9b402a1b263",
		"accounts/1":  "c169c2a798699f67a4a57e6c8f5cfe76ed32b00937df73580f92f010b6d36c29",
		"mcpaccess/1": "7f54c8b2617fb399279903a77afc30be1c18d465652775b50cc210aab707955c",
	},
}

// publishedSQLiteSchemas 早先发布的两段 SQLite 建表语句的 SHA-256: 它们原样成为第 1 步, 已建好表的应用只补登版本。
var publishedSQLiteSchemas = map[sqlstore.Component]string{
	sqlstore.ComponentRecords:  "ba0a71c43b2f31eafdfb0ccd6c8cf279b9630059aaaa685d2fae3578796dd63d",
	sqlstore.ComponentAccounts: "09622c06c979d0399420c82c6f357f20d5388ebd61107151c73399f6d969f71b",
}

var (
	dialects   = []sqlstore.Dialect{sqlstore.SQLite, sqlstore.MySQL}
	components = []sqlstore.Component{sqlstore.ComponentRecords, sqlstore.ComponentAccounts, sqlstore.ComponentMCPAccess}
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

func TestMigrations_两种方言一一对应(t *testing.T) {
	for _, c := range components {
		a, b := sqlstore.SQLite.Migrations(c), sqlstore.MySQL.Migrations(c)
		if len(a) != len(b) {
			t.Fatalf("%s: 步数 %d / %d", c, len(a), len(b))
		}
		for i := range a {
			if a[i].Name != b[i].Name || !slices.Equal(a[i].CreatedTables(), b[i].CreatedTables()) {
				t.Errorf("%s 第 %d 步: %v / %v", c, i+1, a[i].CreatedTables(), b[i].CreatedTables())
			}
		}
	}
}

// MySQL / TiDB 的步骤只建新表 (最后登记版本), 不动已有的表: DDL 不在事务里, 做到一半断掉时只要删掉这一步建的空表就能重来
// (见 sqlschema 的包说明)。以后要给已有的表加列时, 那一步的「撤掉重来」要写进说明, 再改这里。
func TestMigrations_MySQL的步骤只建新表(t *testing.T) {
	for _, c := range components {
		for _, s := range sqlstore.MySQL.Migrations(c) {
			for i, st := range s.Statements[:len(s.Statements)-1] {
				if !strings.HasPrefix(st, "CREATE TABLE ") {
					t.Errorf("%s 第 %d 步第 %d 句不是建表: %.60s", c, s.Version, i+1, st)
				}
			}
		}
	}
}

func TestAdoptExistingSchema_参数(t *testing.T) {
	for name, adopt := range map[string]func() ([]string, error){
		"不认识的组": func() ([]string, error) { return sqlstore.SQLite.AdoptExistingSchema(t.Context(), nil, "nope") },
		"零值方言": func() ([]string, error) {
			return (sqlstore.Dialect{}).AdoptExistingSchema(t.Context(), nil, sqlstore.ComponentRecords)
		},
		"没给连接": func() ([]string, error) {
			return sqlstore.SQLite.AdoptExistingSchema(t.Context(), nil, sqlstore.ComponentRecords)
		},
	} {
		if stmts, err := adopt(); err == nil || stmts != nil {
			t.Errorf("%s: (%q, %v), 期望报错", name, stmts, err)
		}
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
