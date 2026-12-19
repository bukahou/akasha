package storage_test

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/store/storetest"
)

// 协议状态存储的契约 (storetest 包: 逐个方法): 内存实现与这里的 GORM 实现 (Records = GrantStore + ConsentStore)
// 跑同一组断言。这里跑数据库那一半。
//
// 在本测试独占的临时库里跑: 契约里有一条按时间清理的用例, 清理不认测试的标记
// (见 grantstore_purge_test.go)。

func TestRecordsContract_Database(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	storetest.Run(t, func(t *testing.T) storetest.Env {
		tag := fmt.Sprintf("records-%d", time.Now().UnixNano())
		t.Cleanup(func() { deleteRowsTaggedPrefix(t, db, tag) })
		return storetest.Env{Records: storage.NewRecords(db), Tag: tag, Users: decimalUsers, ConsentByID: consentByID(db)}
	})
}

// consentByID 按行号读一条同意记录 (含已撤销的), 给契约测试看撤销之后的行。
func consentByID(db *gorm.DB) func(ctx context.Context, id int64) (*consent.Record, error) {
	return func(ctx context.Context, id int64) (*consent.Record, error) {
		var row storage.ConsentRow
		err := db.WithContext(ctx).Where("id = ?", id).Take(&row).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return &consent.Record{ID: row.ID, UserID: account.UserID(strconv.FormatInt(row.UserID, 10)), ClientID: row.ClientID,
			Resource: row.Resource, Scope: row.Scope, CreatedAt: row.CreatedAt, RevokedAt: row.RevokedAt}, nil
	}
}

// decimalUsers 本服务的用户编号是 users.id 的十进制写法 (见 userid.go); 契约测试用这种形状的编号。
var decimalUsers = [3]account.UserID{"9000001", "9000002", "9000003"}

// deleteRowsTaggedPrefix 删掉 client_id 以 tag 开头的行 (四张表)。
func deleteRowsTaggedPrefix(t *testing.T, db *gorm.DB, tag string) {
	t.Helper()
	for _, model := range []any{&storage.AuthCodeRow{}, &storage.RefreshTokenRow{}, &storage.PairwiseSubRow{}, &storage.ConsentRow{}} {
		if err := db.Where("client_id LIKE ?", tag+"%").Delete(model).Error; err != nil {
			t.Errorf("清理测试数据失败 (%T): %v", model, err)
		}
	}
}
