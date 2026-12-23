package localaccount_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// recordingFlows 记下写进流程存储的每一份值。
type recordingFlows struct {
	localaccount.FlowStore
	mu     sync.Mutex
	values [][]byte
}

func (r *recordingFlows) PutFlow(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	r.mu.Lock()
	r.values = append(r.values, bytes.Clone(value))
	r.mu.Unlock()
	return r.FlowStore.PutFlow(ctx, key, value, ttl)
}

// 码存储与流程存储里只有口令的指纹: 读到它们的人拿不到能离线猜的口令哈希 (整串、盐、摘要都没有)。
func TestPasswordMark_不把存着的哈希带进别的存储(t *testing.T) {
	const mail = "alice@example.com"
	ctx := context.Background()
	flows := &recordingFlows{}
	h := newHarness(t, func(c *localaccount.Config) {
		flows.FlowStore, c.Flows = c.Flows, flows
	})
	id := h.user("alice", mail, strongPassword)
	h.dir.setMustChange(id)
	step, err := h.signIn("alice", strongPassword)
	mustPend(t, step, err, localaccount.ActionChangePassword)
	h.startRecovery(mail)
	if _, err := h.a.Admin.IssueSetupCode(ctx, localaccount.SetupRequest{UserID: id, Reason: localaccount.SetupReset, Delivery: localaccount.SetupReturn}); err != nil {
		t.Fatal(err)
	}
	stored := h.dir.password(id).Hash
	parts := strings.Split(stored, "$") // $argon2id$v=…$m=…,t=…,p=…$盐$摘要
	if len(parts) != 6 {
		t.Fatalf("哈希的形状变了: %d 段", len(parts))
	}
	written := map[string]string{}
	for _, p := range []messages.Purpose{messages.PurposeRecoverPassword, messages.PurposeSetupPassword} {
		rec, _, found, err := h.codes.FindPendingCode(ctx, string(p), string(id))
		if err != nil || !found {
			t.Fatalf("%s 的码不在: %v", p, err)
		}
		written[string(p)] = rec.Payload
	}
	if len(flows.values) == 0 {
		t.Fatal("没有写过流程 (这条测试的前提)")
	}
	written["flow"] = string(bytes.Join(flows.values, nil))
	for where, value := range written {
		for _, secret := range []string{stored, parts[4], parts[5]} {
			if strings.Contains(value, secret) {
				t.Errorf("%s 里带着存着的口令哈希 (或它的一段)", where)
			}
		}
	}
}
