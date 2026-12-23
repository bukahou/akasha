package redisstore_test

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/redisstore"
)

// testdata/gokit-v0.2.0-epoch.json: gokit localauth v0.2.0 的 Redis 吊销纪元存储写下的一个键 (前缀、键、值)。
// 沿用原来的前缀, 内核读得出它, 自己写的也是同一个格式。
type epochFixture struct {
	RedisEpoch struct {
		Prefix string    `json:"prefix"`
		User   string    `json:"user"`
		Epoch  time.Time `json:"epoch"`
		Key    string    `json:"key"`
		Value  string    `json:"value"`
		HasTTL bool      `json:"has_ttl"`
	} `json:"redis_epoch"`
}

func TestGokitCompat_吊销纪元(t *testing.T) {
	b, err := os.ReadFile("testdata/gokit-v0.2.0-epoch.json")
	if err != nil {
		t.Fatal(err)
	}
	var f epochFixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	fx := f.RedisEpoch
	c := client(t)
	ctx := t.Context()
	// 前缀加一段本次运行独有的, 不碰别人的键; 键 = 前缀 + 用户编号 的关系照旧
	prefix := fmt.Sprintf("idptest:%d:%s", time.Now().UnixNano(), fx.Prefix)
	t.Cleanup(func() { deleteKeys(t, c, prefix) })
	if fx.Key != fx.Prefix+fx.User {
		t.Fatalf("夹具的键 %q 不是 前缀 + 用户编号", fx.Key)
	}
	if err := c.Set(ctx, prefix+fx.User, fx.Value, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	s, err := redisstore.NewStore(c, redisstore.WithPrefix(prefix+"la:"), redisstore.WithEpochPrefix(prefix))
	if err == nil {
		t.Fatal("纪元前缀包住了别的键的前缀却构造成功了")
	}
	s, err = redisstore.NewStore(c, redisstore.WithPrefix(fmt.Sprintf("idptest:%d:la:", time.Now().UnixNano())), redisstore.WithEpochPrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := s.LoadEpoch(ctx, fx.User)
	if err != nil || !found || !got.Equal(fx.Epoch) {
		t.Fatalf("读 gokit 写的纪元: (%v, %v, %v), 期望 %v", got, found, err, fx.Epoch)
	}
	// 内核自己写: 同一个格式 (十进制的 Unix 秒), 带过期
	if err := s.AdvanceEpoch(ctx, "u-2", fx.Epoch); err != nil {
		t.Fatal(err)
	}
	v, err := c.Get(ctx, prefix+"u-2").Result()
	if err != nil || v != fx.Value {
		t.Errorf("内核写的值 %q (%v), gokit 写的是 %q", v, err, fx.Value)
	}
	if ttl, _ := c.TTL(ctx, prefix+"u-2").Result(); fx.HasTTL && ttl <= 0 {
		t.Errorf("内核写的纪元没有过期 (%v)", ttl)
	}
	// 只前进: gokit 写下的纪元不会被更早的值往回拨
	if err := s.AdvanceEpoch(ctx, fx.User, fx.Epoch.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.LoadEpoch(ctx, fx.User); !got.Equal(fx.Epoch) {
		t.Errorf("纪元被往回拨到了 %v", got)
	}
}
