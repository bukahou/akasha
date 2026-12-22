package sqlschema_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"
)

func step(v int, stmts ...string) sqlschema.Step {
	return sqlschema.Step{Component: "demo", Version: v, Name: "第一步", Statements: append(stmts, sqlschema.RecordVersion("demo", v))}
}

func TestChecksum_每一个字节都算数(t *testing.T) {
	a := step(1, "CREATE TABLE t (a INTEGER)")
	same := step(1, "CREATE TABLE t (a INTEGER)")
	if a.Checksum() != same.Checksum() || len(a.Checksum()) != 64 {
		t.Fatalf("同样的步骤 Checksum 不同或长度不对: %s / %s", a.Checksum(), same.Checksum())
	}
	for name, b := range map[string]sqlschema.Step{
		"语句改一个字节": step(1, "CREATE TABLE t (b INTEGER)"),
		"多一个空格":   step(1, "CREATE TABLE t  (a INTEGER)"),
		"说明改了":    {Component: "demo", Version: 1, Name: "第1步", Statements: a.Statements},
		"组名改了":    {Component: "dem", Version: 1, Name: a.Name, Statements: a.Statements},
		"语句拆开":    {Component: "demo", Version: 1, Name: a.Name, Statements: []string{"CREATE TABLE t ", "(a INTEGER)", a.Statements[1]}},
	} {
		if b.Checksum() == a.Checksum() {
			t.Errorf("%s: Checksum 没变", name)
		}
	}
}

func TestFrozenViolations(t *testing.T) {
	steps := []sqlschema.Step{step(1, "CREATE TABLE t (a INTEGER)"), step(2, "ALTER TABLE t ADD b INTEGER")}
	frozen := map[string]string{"demo/1": steps[0].Checksum(), "demo/2": steps[1].Checksum()}
	if v := sqlschema.FrozenViolations(steps, frozen); len(v) != 0 {
		t.Fatalf("没改也报: %v", v)
	}
	// 阳性对照: 改一个已发布步骤的一个字节、去掉一步、加了没登记的一步, 都要报出来
	changed := slices.Clone(steps)
	changed[0] = step(1, "CREATE TABLE t (a INTEGEr)")
	if v := sqlschema.FrozenViolations(changed, frozen); len(v) != 1 || !strings.Contains(v[0], "demo/1") {
		t.Errorf("改了一个字节: %v", v)
	}
	if v := sqlschema.FrozenViolations(steps[:1], frozen); len(v) != 1 || !strings.Contains(v[0], "demo/2") {
		t.Errorf("去掉一步: %v", v)
	}
	added := append(slices.Clone(steps), step(3, "ALTER TABLE t ADD c INTEGER"))
	if v := sqlschema.FrozenViolations(added, frozen); len(v) != 1 || !strings.Contains(v[0], "demo/3") {
		t.Errorf("新加的一步没登记: %v", v)
	}
}

func TestValidate(t *testing.T) {
	good := []sqlschema.Step{step(1, "CREATE TABLE t (a INTEGER)"), step(2, "ALTER TABLE t ADD b INTEGER")}
	if err := sqlschema.Validate("demo", good); err != nil {
		t.Fatal(err)
	}
	for name, steps := range map[string][]sqlschema.Step{
		"编号不连续":   {good[0], step(3, "x")},
		"不从 1 起":  {step(2, "x")},
		"组名不对":    {{Component: "other", Version: 1, Statements: []string{sqlschema.RecordVersion("other", 1)}}},
		"没登记版本":   {{Component: "demo", Version: 1, Statements: []string{"CREATE TABLE t (a INTEGER)"}}},
		"登记的步数不对": {{Component: "demo", Version: 1, Statements: []string{sqlschema.RecordVersion("demo", 2)}}},
		"有空的一项":   {step(1, " ")},
	} {
		if err := sqlschema.Validate("demo", steps); err == nil {
			t.Errorf("%s: 没报错", name)
		}
	}
}

func TestScript(t *testing.T) {
	s := step(1, "CREATE TABLE a (x INTEGER);\nCREATE TABLE b (y INTEGER);\n")
	want := "CREATE TABLE a (x INTEGER);\nCREATE TABLE b (y INTEGER);\n\n" +
		"INSERT INTO idp_schema_versions (component, version) VALUES ('demo', 1);\n\n"
	if got := s.Script(); got != want {
		t.Errorf("脚本:\n%q\n期望:\n%q", got, want)
	}
}

func TestRecordVersion_组名不合规则是编程错误(t *testing.T) {
	for _, c := range []string{"", "Demo", "demo'); DROP TABLE x; --", strings.Repeat("a", 33)} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("组名 %q 没有 panic", c)
				}
			}()
			sqlschema.RecordVersion(c, 1)
		}()
	}
}

func TestCreateVersionTable(t *testing.T) {
	for _, f := range []sqlschema.Flavor{sqlschema.FlavorSQLite, sqlschema.FlavorMySQL} {
		if s := sqlschema.CreateVersionTable(f); !strings.HasPrefix(s, "CREATE TABLE IF NOT EXISTS idp_schema_versions") {
			t.Errorf("%d: %s", f, s)
		}
	}
}

func TestCreatedTables(t *testing.T) {
	s := step(1, sqlschema.CreateVersionTable(sqlschema.FlavorMySQL),
		"-- CREATE TABLE in_a_comment\nCREATE TABLE a (x INTEGER);\nCREATE TABLE IF NOT EXISTS b_2x (y INTEGER);\n", "CREATE INDEX i ON a (x)", "CREATE TABLE c (z INTEGER)")
	if got := s.CreatedTables(); !slices.Equal(got, []string{"a", "b_2x", "c"}) {
		t.Errorf("得到 %v, 期望 a、b_2x、c (不含版本表)", got)
	}
}
