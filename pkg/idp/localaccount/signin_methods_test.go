package localaccount_test

import (
	"context"
	"errors"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

func TestMethods_List(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	id := h.user("alice", "alice@example.com", strongPassword)
	list, err := h.a.Methods.List(ctx, id)
	if err != nil || len(list) != 1 || list[0].Kind != localaccount.MethodPassword || list[0].Removable {
		t.Fatalf("只有口令: %+v (%v)", list, err)
	}
	noPassword := h.dir.add("bob", "", false, "")
	if list, err := h.a.Methods.List(ctx, noPassword); err != nil || len(list) != 0 {
		t.Fatalf("没有口令: %+v (%v)", list, err)
	}
	if _, err := h.a.Methods.List(ctx, "nobody"); !errors.Is(err, localaccount.CodeUserNotFound) {
		t.Fatalf("不存在的用户: %v", err)
	}
	// 管理面看得到停用的账号
	h.dir.setEnabled(id, false)
	if list, err := h.a.Admin.Methods(ctx, id); err != nil || len(list) != 1 {
		t.Fatalf("管理面: %+v (%v)", list, err)
	}
}
