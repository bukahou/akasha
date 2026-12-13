package consent_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/consent"
	"github.com/bukahou/akasha/internal/consent/consenttest"
)

// 同意记录存储的契约 (consenttest 包): 内存实现与数据库实现跑同一组断言。这里跑内存实现那一半。

func TestStoreContract_Memory(t *testing.T) {
	consenttest.Run(t, func(*testing.T) (consent.Store, string) {
		return consent.NewMemStore(), fmt.Sprintf("mem-%d", time.Now().UnixNano())
	})
}
