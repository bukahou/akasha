package redisstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/redisstore"
)

type noUsers struct{}

func (noUsers) GetLocalUser(context.Context, account.UserID) (*account.User, error) { return nil, nil }

// 键的过期与门面的策略对不上 (短于策略要的保留期) 时 localaccount.NewAccounts 报 misconfigured; 默认的过期配默认的策略能构造。
// 构造都不做 I/O, 不要 Redis。
func TestRetention_短于策略时构造失败(t *testing.T) {
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer c.Close()
	build := func(policy localaccount.Policy, opts ...redisstore.Option) error {
		st, err := redisstore.NewStore(c, opts...)
		if err != nil {
			t.Fatal(err)
		}
		_, err = localaccount.NewAccounts(localaccount.Config{Users: noUsers{}, LoginCounters: st, Epochs: st, Policy: policy})
		return err
	}
	if err := build(localaccount.Policy{}); err != nil {
		t.Fatalf("默认的过期配默认的策略应能构造: %v", err)
	}
	for name, err := range map[string]error{
		"计数的过期 1 小时":          build(localaccount.Policy{}, redisstore.WithCounterTTL(time.Hour)),
		"纪元的过期 1 天":           build(localaccount.Policy{}, redisstore.WithEpochTTL(24*time.Hour)),
		"会话总时长调到 180 天, 纪元默认": build(localaccount.Policy{Sessions: localaccount.SessionPolicy{MaxLifetime: 180 * 24 * time.Hour}}),
	} {
		if localaccount.CodeOf(err) != localaccount.CodeMisconfigured {
			t.Errorf("%s: 应报 misconfigured, 得到 %v", name, err)
		}
	}
	if err := build(localaccount.Policy{Sessions: localaccount.SessionPolicy{MaxLifetime: 180 * 24 * time.Hour}},
		redisstore.WithEpochTTL(181*24*time.Hour)); err != nil {
		t.Fatalf("纪元的过期跟着调长之后应能构造: %v", err)
	}
}
