package embedapp_test

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 用法 ③ 的几条约定, 在示例应用上核对。

// 注销走身份内核: 本地账号模块的注销入口回配置错误 (它不清协议状态、不留稳定键的墓碑), 成员、口令都不动。
func TestUsage3_本地模块的注销入口不可用(t *testing.T) {
	h := startHost(t)
	h.byKey = map[string]account.UserID{}
	ctx := context.Background()
	key := "del-" + strings.ToLower(rand.Text())
	member := conformance.TestUser{Key: key, Email: key + "@example.test", Name: "Del"}
	id := h.ensurePasswordMember(t, member)
	proof := localaccount.Authentication{UserID: id, At: time.Now(), Level: localaccount.AssuranceAAL1, AMR: []string{"pwd"}}
	if _, err := h.app.Accounts().Deletion.Delete(ctx, proof, account.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) ||
		!strings.Contains(err.Error(), "Engine.DeleteAccount") {
		t.Errorf("本地模块的自助注销: %v, 期望配置错误并点名 Engine.DeleteAccount", err)
	}
	if _, err := h.app.Accounts().Admin.DeleteAccount(ctx, id, account.DeleteHooks{}); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Errorf("本地模块的管理员删人: %v, 期望配置错误", err)
	}
	if u, err := h.app.Members().GetUserByID(ctx, id); err != nil || u == nil || !u.Enabled {
		t.Fatalf("回了配置错误, 成员却被停用或删掉了: %+v (%v)", u, err)
	}
	var n int
	if err := h.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM idp_local_passwords WHERE user_id = ?", string(id)).Scan(&n); err != nil || n != 1 {
		t.Errorf("口令: %d 行 (%v), 期望还在", n, err)
	}
}
