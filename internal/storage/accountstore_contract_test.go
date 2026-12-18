package storage_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account/accounttest"
)

// 账号存储的契约 (accounttest 包): 内存实现与这里的 GORM 实现 (AccountStore) 跑同一组断言。
// 这里跑数据库那一半。只动带本用例标记的行 (上游名 accounttest、上游编号与用户名以标记开头)。
func TestAccountStoreContract_Database(t *testing.T) {
	db := storagetest.Open(t)
	accounttest.Run(t, func(t *testing.T) accounttest.Env {
		tag := fmt.Sprintf("acct-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			if err := db.Exec("DELETE FROM federated_identities WHERE provider = ? AND subject LIKE ?", accounttest.Provider, tag+"%").Error; err != nil {
				t.Errorf("清理上游身份失败: %v", err)
			}
			if err := db.Exec("DELETE FROM users WHERE username LIKE ?", tag+"%").Error; err != nil {
				t.Errorf("清理用户失败: %v", err)
			}
		})
		return accounttest.Env{Store: storage.NewAccountStore(db), Tag: tag}
	})
}
