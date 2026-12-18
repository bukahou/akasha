package storage

import (
	"math"
	"strconv"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// TestUserID_十进制来回 表内主键 → 编号 → 表内主键, 原样回来。
func TestUserID_十进制来回(t *testing.T) {
	for _, n := range []int64{1, 7, 42, 1000000, math.MaxInt64} {
		id := userIDOf(n)
		if string(id) != strconv.FormatInt(n, 10) {
			t.Errorf("%d → %q", n, id)
		}
		if back, ok := rowUserID(id); !ok || back != n {
			t.Errorf("%q → (%d, %v), 期望 (%d, true)", id, back, ok, n)
		}
	}
}

// TestUserID_不是本服务的格式 只认 userIDOf 给得出的写法; 别的一律不认, 不猜、不截断。
func TestUserID_不是本服务的格式(t *testing.T) {
	for _, id := range []account.UserID{
		"", "0", "-1", "+1", "01", " 1", "1 ", "1.0", "1e3", "0x10", "abc", "42abc",
		"9223372036854775808",                 // 超出 int64
		"1; DROP TABLE users", "user-1", "４２", // 全角数字
	} {
		if n, ok := rowUserID(id); ok {
			t.Errorf("%q 被认成了 %d", id, n)
		}
	}
}
