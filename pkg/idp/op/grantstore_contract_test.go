package op_test

import (
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// 授权记录存储的契约 (optest 包): 内存实现与各宿主的数据库实现跑同一组测试。
// 这里跑内存实现那一半。

func TestGrantStoreContract_Memory(t *testing.T) {
	newEnv := func(*testing.T) optest.Env {
		return optest.Env{Store: optest.NewStore(op.NewMemoryRecords()), Tag: optest.UniqueTag("mem"), Users: opaqueUsers}
	}
	optest.Run(t, newEnv)
	optest.RunClientExpirer(t, newEnv)
}

// opaqueUsers 内存实现用的用户编号: 不是整数的形状 —— 库不能假设编号的形状。
var opaqueUsers = [2]account.UserID{"0F8FAD5B-D9CB-469F-A165-70867728950E", "user-Ab_09"}
