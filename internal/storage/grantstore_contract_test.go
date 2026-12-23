package storage_test

import (
	"testing"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/op/optest"
)

// 授权记录的契约 (optest 包: 判定 op.Grants 架在存储上): 内存实现与 GrantStore (真实数据库) 跑同一组测试。
// 这里跑数据库那一半, 两遍: 一遍用默认连接, 一遍让 RowsAffected 按匹配行数计
// (见 storagetest.OpenCountingMatchedRows) —— 连接参数不同, 结果必须相同。

func TestGrantStoreContract_Database(t *testing.T) {
	db := storagetest.Open(t)
	optest.Run(t, grantStoreEnv(db))
	optest.RunClientExpirer(t, grantStoreEnv(db))
}

func TestGrantStoreContract_DatabaseCountingMatchedRows(t *testing.T) {
	optest.Run(t, grantStoreEnv(storagetest.OpenCountingMatchedRows(t)))
}

func grantStoreEnv(db *gorm.DB) optest.NewEnv {
	return func(t *testing.T) optest.Env {
		tag := optest.UniqueTag("contract")
		t.Cleanup(func() { deleteTaggedGrantRows(t, db, tag) })
		return optest.Env{Store: optest.NewStore(storage.NewGrantStore(db)), Tag: tag, Users: [2]account.UserID{"7", "8"}}
	}
}

// deleteTaggedGrantRows 删掉一个用例写入的全部行 (三张表都以 client_id 打标记; 标记之后还可以带后缀)。
func deleteTaggedGrantRows(t *testing.T, db *gorm.DB, tag string) {
	t.Helper()
	for _, model := range []any{&storage.AuthCodeRow{}, &storage.RefreshTokenRow{}, &storage.PairwiseSubRow{}} {
		if err := db.Where("client_id LIKE ?", tag+"%").Delete(model).Error; err != nil {
			t.Errorf("清理测试数据失败 (%T): %v", model, err)
		}
	}
}
