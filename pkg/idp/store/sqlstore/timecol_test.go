package sqlstore

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// 对真实数据库的契约测试在不发布的子模块 pkg/idp/examples (SQLite 驱动只在那里); 这里只测不需要数据库的部分。

func TestUnixRounding(t *testing.T) {
	whole := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	half := whole.Add(500 * time.Millisecond)
	if unixFloor(half) != whole.Unix() || unixCeil(half) != whole.Unix()+1 {
		t.Errorf("带小数: floor %d ceil %d", unixFloor(half), unixCeil(half))
	}
	if unixFloor(whole) != whole.Unix() || unixCeil(whole) != whole.Unix() {
		t.Errorf("整秒: floor %d ceil %d", unixFloor(whole), unixCeil(whole))
	}
	// 1970 年之前: 仍是向下 / 向上取整
	old := time.Date(1969, 12, 31, 23, 59, 59, 500_000_000, time.UTC)
	if unixFloor(old) != -1 || unixCeil(old) != 0 {
		t.Errorf("1970 年之前: floor %d ceil %d", unixFloor(old), unixCeil(old))
	}
	if got := timeOf(whole.Unix()); got.Location() != time.UTC || !got.Equal(whole) {
		t.Errorf("读回 %v", got)
	}
	if timePtrOf(nullableUnix(nil)) != nil {
		t.Error("nil 时刻读回不是 nil")
	}
}

func TestNewUUID(t *testing.T) {
	shape := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for range 100 {
		id := newUUID()
		if !shape.MatchString(id) || seen[id] {
			t.Fatalf("编号 %q (形状不对或重复)", id)
		}
		seen[id] = true
	}
}

func TestSchema_每张表都在(t *testing.T) {
	for _, table := range []string{"idp_auth_codes", "idp_refresh_tokens", "idp_pairwise_subs", "idp_consents"} {
		if !strings.Contains(SQLite.RecordsSchema(), "CREATE TABLE "+table+" (") {
			t.Errorf("RecordsSchema 里没有 %s", table)
		}
	}
	for _, table := range []string{"idp_users", "idp_identities"} {
		if !strings.Contains(SQLite.AccountsSchema(), "CREATE TABLE "+table+" (") {
			t.Errorf("AccountsSchema 里没有 %s", table)
		}
	}
}
