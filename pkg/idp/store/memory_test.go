package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/store"
	"github.com/bukahou/akasha/pkg/idp/store/storetest"
)

// 存储的契约 (storetest 包): 内存实现与数据库实现 (akasha 外壳的 storage 包) 跑同一组断言。
// 这里跑内存实现那一半。

func TestRecordsContract_Memory(t *testing.T) {
	storetest.Run(t, func(*testing.T) storetest.Env {
		return storetest.Env{Records: store.NewMemory(), Tag: fmt.Sprintf("mem-%d", time.Now().UnixNano())}
	})
}
