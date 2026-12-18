package op_test

import (
	"testing"

	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// 授权记录存储的契约 (optest 包): 内存实现与数据库实现 (akasha 外壳的 storage.GrantStore)
// 跑同一组测试。这里跑内存实现那一半。

func TestGrantStoreContract_Memory(t *testing.T) {
	optest.Run(t, func(*testing.T) optest.Env {
		return optest.Env{Store: optest.NewStore(op.NewMemoryRecords()), Tag: optest.UniqueTag("mem")}
	})
}
