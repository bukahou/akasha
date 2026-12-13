package storage_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/consent"
	"github.com/bukahou/akasha/internal/consent/consenttest"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
)

// 同意记录存储的契约 (consenttest 包): 内存实现与 ConsentStore (真实数据库) 跑同一组断言。
// 这里跑数据库那一半。

func TestStoreContract_Database(t *testing.T) {
	db := storagetest.Open(t)
	consenttest.Run(t, func(t *testing.T) (consent.Store, string) {
		tag := fmt.Sprintf("consent-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			if err := db.Where("client_id LIKE ?", tag+"%").Delete(&consent.Record{}).Error; err != nil {
				t.Errorf("清理测试数据失败: %v", err)
			}
		})
		return storage.NewConsentStore(db), tag
	})
}
