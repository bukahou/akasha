package consent

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// faultyStore 可以让读写返回故障的同意记录存储 (测试专用): err 非 nil 时每个方法都返回它 (模拟库出错)。
type faultyStore struct {
	*MemoryStore
	err error
}

func (f *faultyStore) Insert(ctx context.Context, rec *Record) error {
	if f.err != nil {
		return f.err
	}
	return f.MemoryStore.Insert(ctx, rec)
}

func (f *faultyStore) ActiveFor(ctx context.Context, userID account.UserID, clientID, resource string) ([]Record, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.MemoryStore.ActiveFor(ctx, userID, clientID, resource)
}

func (f *faultyStore) ListActive(ctx context.Context, userID account.UserID) ([]Record, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.MemoryStore.ListActive(ctx, userID)
}

func (f *faultyStore) RevokeActive(ctx context.Context, userID account.UserID, clientID, resource string, at time.Time) ([]int64, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.MemoryStore.RevokeActive(ctx, userID, clientID, resource, at)
}
