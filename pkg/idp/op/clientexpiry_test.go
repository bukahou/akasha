package op_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/op"
)

// failingExpirer 作废总是失败, 另记下收到的 ctx 是不是已经取消。
type failingExpirer struct {
	op.GrantRecords
	canceled bool
}

func (f *failingExpirer) ExpireClient(ctx context.Context, _ string, _ time.Time) (int64, error) {
	f.canceled = ctx.Err() != nil
	return 0, errors.New("storage down")
}

// 作废没做成要留痕: 存储没有实现 ClientExpirer, 或作废时出错。请求取消了也照做。
func TestMismatchedClientExpirer_没做成要留痕(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	failing := &failingExpirer{GrantRecords: op.NewMemoryRecords()}
	for name, records := range map[string]op.GrantRecords{
		"没有实现": struct{ op.GrantRecords }{op.NewMemoryRecords()}, "出错": failing,
	} {
		var logs bytes.Buffer
		op.MismatchedClientExpirer(records, slog.New(slog.NewTextHandler(&logs, nil)))(ctx, "https://client.example.test/oauth/cli")
		if got := logs.String(); !strings.Contains(got, "level=ERROR") || !strings.Contains(got, "client_metadata.owner_mismatch") || !strings.Contains(got, "/oauth/cli") {
			t.Errorf("%s: 日志 = %q", name, got)
		}
	}
	if failing.canceled {
		t.Error("请求取消之后作废也跟着取消了")
	}
}
