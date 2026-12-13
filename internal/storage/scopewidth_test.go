package storage_test

import (
	"testing"

	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// TestScopeColumns_与长度上限一致 授权记录里每个 scope 列的宽度都等于 resource.MaxScopeLength:
// 授权请求的解析按它拒绝超长的 scope, 列改窄了而上限没跟上, 超长的就又要到写库时才失败。
func TestScopeColumns_与长度上限一致(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	var cols []struct {
		TableName string
		Width     int
	}
	if err := db.Raw(`SELECT table_name AS table_name, character_maximum_length AS width
		FROM information_schema.columns
		WHERE table_schema = DATABASE() AND column_name = 'scope' ORDER BY table_name`).Scan(&cols).Error; err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"auth_codes": true, "refresh_tokens": true, "consents": true}
	for _, c := range cols {
		if !want[c.TableName] {
			t.Errorf("表 %s 也有 scope 列: 它的宽度要不要受同一个上限约束, 先确认再加进来", c.TableName)
			continue
		}
		delete(want, c.TableName)
		if c.Width != resource.MaxScopeLength {
			t.Errorf("%s.scope 宽 %d, 上限是 %d", c.TableName, c.Width, resource.MaxScopeLength)
		}
	}
	for table := range want {
		t.Errorf("%s 没有 scope 列", table)
	}
}
