package storage

import (
	"gorm.io/gorm"

	"github.com/bukahou/akasha/pkg/idp/store"
)

// Records 协议状态的全部存储 (store.Records): 授权记录与 pairwise 映射 (GrantStore)、同意记录 (ConsentStore),
// 共用一个连接池。
type Records struct {
	*GrantStore
	*ConsentStore
}

var _ store.Records = (*Records)(nil)

func NewRecords(db *gorm.DB) *Records {
	return &Records{GrantStore: NewGrantStore(db), ConsentStore: NewConsentStore(db)}
}
