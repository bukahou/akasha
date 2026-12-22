package redisstore_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/redisstore"
)

// 一个用户的会话集合 (u:<用户>) 不会只增不减: 记录已被 Redis 过期掉的编号, 这个用户下一次建会话时从集合里去掉
// (常登录的用户每次建会话都刷新集合的过期, 不顺手清就一直留着; 列出会话的往返次数随之增长)。
func TestSessions_用户的会话集合去掉已过期的编号(t *testing.T) {
	c := client(t)
	ctx := t.Context()
	prefix := fmt.Sprintf("idptest:uset:%d:", time.Now().UnixNano())
	s, err := redisstore.NewStore(c, redisstore.WithPrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { deleteKeys(t, c, prefix) })
	now := time.Now()
	create := func(hash string) string {
		t.Helper()
		rec, err := s.CreateSession(ctx, localaccount.SessionRecord{UserID: "u1", CreatedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}, localaccount.RefreshHashes{Token: []byte(hash)})
		if err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	gone1, gone2, kept := create("h1"), create("h2"), create("h3")
	// Redis 自己过期掉了这两条的记录键 (这里直接删, 效果相同)
	if err := c.Del(ctx, prefix+"{s}r:"+gone1, prefix+"{s}r:"+gone2).Err(); err != nil {
		t.Fatal(err)
	}
	latest := create("h4")
	members, err := c.SMembers(ctx, prefix+"{s}u:u1").Result()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(members)
	want := []string{kept, latest}
	slices.Sort(want)
	if !slices.Equal(members, want) {
		t.Fatalf("用户的会话集合 %v, 期望只剩还在的 %v", members, want)
	}
	list, err := s.ListUserSessions(ctx, "u1")
	if err != nil || len(list) != 2 {
		t.Fatalf("列出会话 %d 条 (%v), 期望 2", len(list), err)
	}
}
