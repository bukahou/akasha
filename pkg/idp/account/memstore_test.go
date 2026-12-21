package account_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/account/accounttest"
)

// 账号存储的契约 (accounttest 包): 内存实现与数据库实现 (akasha 外壳的 storage 包) 跑同一组断言。
// 这里跑内存实现那一半。
func TestAccountStoreContract_Memory(t *testing.T) {
	accounttest.Run(t, func(*testing.T) accounttest.Env {
		return accounttest.Env{Store: account.NewMemoryStore(), Tag: fmt.Sprintf("mem-%d", time.Now().UnixNano()), ReportsInternalIDTaken: true}
	})
}
