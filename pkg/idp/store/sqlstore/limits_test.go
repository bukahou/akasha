package sqlstore_test

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"
)

// 授权请求的入口放行的参数, 表里都放得下: 窄了的话, 用户登录完、签授权码时才写不进库。
func TestRecordsSchema_放得下入口放行的参数(t *testing.T) {
	limits := map[string]int{
		"nonce": op.MaxNonceLength, "redirect_uri": op.MaxRedirectURILength, "scope": op.MaxScopeLength,
		"resource": op.MaxResourceLength, "client_id": client.MaxClientIDLength,
	}
	width := map[string]*regexp.Regexp{
		"sqlite": regexp.MustCompile(`length\(CAST\((\w+) AS BLOB\)\) <= (\d+)`),
		"mysql":  regexp.MustCompile(`(?m)^\s*(\w+)\s+VARBINARY\((\d+)\)`),
	}
	for _, d := range dialects {
		seen := map[string]int{}
		for _, step := range d.Migrations(sqlstore.ComponentRecords) {
			for _, m := range width[d.Name()].FindAllStringSubmatch(strings.Join(step.Statements, "\n"), -1) {
				limit, ok := limits[m[1]]
				if !ok {
					continue
				}
				seen[m[1]]++
				if n, _ := strconv.Atoi(m[2]); n < limit {
					t.Errorf("%s 的 %s 宽 %d, 入口放行到 %d", d.Name(), m[1], n, limit)
				}
			}
		}
		for name := range limits {
			if seen[name] == 0 {
				t.Errorf("%s: 没找到 %s 列, 这条核对没生效", d.Name(), name)
			}
		}
	}
}
