package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/store"
	"github.com/bukahou/akasha/pkg/idp/store/storetest"
)

// 存储的契约 (storetest 包): 内存实现与数据库实现 (akasha 外壳的 storage 包) 跑同一组断言。
// 这里跑内存实现那一半。

// opaqueUsers 内存实现用的用户编号: UUID 的形状, 大小写混用, 不是整数 —— 库不能假设编号的形状。
var opaqueUsers = [3]account.UserID{
	"0F8FAD5B-D9CB-469F-A165-70867728950E",
	"7c9e6679-7425-40de-944b-e07fc1f90ae7",
	"user-Ab_09",
}

func TestRecordsContract_Memory(t *testing.T) {
	newEnv := func(*testing.T) storetest.Env {
		mem := store.NewMemory()
		return storetest.Env{Records: mem, Tag: fmt.Sprintf("mem-%d", time.Now().UnixNano()), Users: opaqueUsers,
			ConsentByID: mem.ConsentByID}
	}
	storetest.Run(t, newEnv)
	storetest.RunUserGrantEraser(t, newEnv)
	storetest.RunTombstones(t, newEnv)
}

func TestMCPRecordsContract_Memory(t *testing.T) {
	storetest.RunMCP(t, func(*testing.T) storetest.MCPEnv {
		mem := store.NewMCPMemory()
		return storetest.MCPEnv{Records: mem, Tag: fmt.Sprintf("mcp-%d", time.Now().UnixNano()), Users: opaqueUsers, ConsentByID: mem.ConsentByID}
	})
}
