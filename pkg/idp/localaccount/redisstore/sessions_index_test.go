package redisstore_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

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

// 删掉的会话 (注销时按用户删、过期后清理) 一个键都不剩: 记录、当前与上一个哈希的索引、家族的索引、用户的集合、过期索引。
// 留下的索引虽会自己过期, 期间拿旧令牌来的会查到一条已不存在的会话。
func TestSessions_删掉之后一个键都不剩(t *testing.T) {
	c := client(t)
	ctx := t.Context()
	for name, drop := range map[string]func(s *redisstore.Store, now time.Time) (int64, error){
		"注销": func(s *redisstore.Store, _ time.Time) (int64, error) {
			n, err := s.DeleteUserSessions(ctx, "u1")
			return int64(n), err
		},
		"清理": func(s *redisstore.Store, now time.Time) (int64, error) {
			return s.PurgeSessions(ctx, now.Add(24*time.Hour))
		},
	} {
		t.Run(name, func(t *testing.T) {
			prefix := fmt.Sprintf("idptest:drop:%d:", time.Now().UnixNano())
			s, err := redisstore.NewStore(c, redisstore.WithPrefix(prefix))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { deleteKeys(t, c, prefix) })
			now := time.Now()
			hashes := func(token, family string) localaccount.RefreshHashes {
				h := localaccount.RefreshHashes{Token: []byte(token)}
				if family != "" {
					h.Family = []byte(family)
				}
				return h
			}
			// 四条: 没续过的、续过两次的、从旧格式 (没有家族) 续成新格式的、已吊销的
			for _, steps := range [][]localaccount.RefreshHashes{
				{hashes("a1", "a")}, {hashes("b1", "b"), hashes("b2", "b"), hashes("b3", "b")}, {hashes("c1", ""), hashes("c2", "c")}, {hashes("d1", "d")},
			} {
				rec, err := s.CreateSession(ctx, localaccount.SessionRecord{UserID: "u1", CreatedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}, steps[0])
				if err != nil {
					t.Fatal(err)
				}
				for i, next := range steps[1:] {
					if _, out, err := s.RotateSession(ctx, steps[i], next, now.Add(time.Hour), now, localaccount.Device{}); err != nil || out != localaccount.RotateRotated {
						t.Fatal(out, err)
					}
				}
				if string(steps[0].Family) == "d" {
					if ok, err := s.RevokeSession(ctx, "u1", rec.ID); err != nil || !ok {
						t.Fatal(ok, err)
					}
				}
			}
			if keys := allKeys(t, c, prefix); len(keys) < 4*3 {
				t.Fatalf("装置不对: 只有 %d 个键", len(keys))
			}
			if n, err := drop(s, now); err != nil || n != 4 {
				t.Fatalf("删了 %d 条 (%v), 期望 4", n, err)
			}
			if keys := allKeys(t, c, prefix); len(keys) != 0 {
				t.Errorf("还剩 %d 个键: %v", len(keys), keys)
			}
		})
	}
}

func allKeys(t *testing.T, c *redis.Client, prefix string) []string {
	t.Helper()
	keys, err := c.Keys(t.Context(), prefix+"*").Result()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}
