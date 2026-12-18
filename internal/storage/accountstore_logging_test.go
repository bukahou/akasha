package storage_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/account"
)

// TestResolve_建号日志不带用户名 建号的日志不写用户名 (由邮箱前缀生成, 可能就是邮箱的一部分)。
// 用测试独有的上游 subject 建号, 结束按 internal_id 删。
func TestResolve_建号日志不带用户名(t *testing.T) {
	db := storagetest.Open(t)
	svc := account.NewService(storage.NewAccountStore(db))
	subject := fmt.Sprintf("logtest-%d", time.Now().UnixNano())
	id := account.UpstreamIdentity{Provider: "testprovider", Subject: subject, Email: "distinctive" + subject + "@example.test", Name: "Some One"}
	internalID := account.DeriveInternalID(id.Provider, id.Subject)
	t.Cleanup(func() {
		db.Exec("DELETE fi FROM federated_identities fi JOIN users u ON fi.user_id = u.id WHERE u.internal_id = ?", internalID)
		db.Exec("DELETE FROM users WHERE internal_id = ?", internalID)
	})

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	u, err := svc.ResolveUpstreamIdentity(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u.Username, "distinctive") {
		t.Fatalf("测试前提: 用户名应由邮箱前缀生成, 实际 %q", u.Username)
	}
	var created map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "联邦建号" {
			created = m
		}
	}
	if created == nil {
		t.Fatalf("没有建号日志: %s", buf.String())
	}
	if _, ok := created["username"]; ok || strings.Contains(buf.String(), "distinctive") {
		t.Errorf("建号日志里有用户名: %s", buf.String())
	}
}
