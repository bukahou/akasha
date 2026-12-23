package redisstore

import (
	"context"
	"slices"
	"time"
)

// scriptBatch 清理、吊销全部时, 一个脚本最多处理几条会话: 脚本跑着的时候整个 Redis 不响应别的请求。
const scriptBatch = 500

// PurgeSessions 一批一批地删, 中途出错时返回已删的条数与错误; 重跑接着删。
func (s *Store) PurgeSessions(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for {
		res, err := purgeSessionsScript.Run(ctx, s.c, []string{s.sessionBase()}, unixCeil(before), scriptBatch).Int64Slice()
		if err != nil {
			return total, wrap("清理会话", err)
		}
		total += res[1]
		if res[0] < scriptBatch {
			return total, nil
		}
	}
}

// RevokeSessionsCreatedBefore 用 ZSCAN 走一遍全部会话的编号 (从头到尾一直在的都走得到; 之后才建的走不走到都不影响),
// 每个脚本最多处理 scriptBatch 条。中途出错时返回已吊销的条数与错误; 重跑接着做。
func (s *Store) RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error) {
	total := 0
	var cursor uint64
	for {
		pairs, next, err := s.c.ZScan(ctx, s.sessionBase()+"x", cursor, "", scriptBatch).Result()
		if err != nil {
			return total, wrap("吊销全部会话", err)
		}
		ids := make([]any, 0, len(pairs)/2)
		for i := 0; i < len(pairs); i += 2 { // 编号与分数交替
			ids = append(ids, pairs[i])
		}
		for batch := range slices.Chunk(ids, scriptBatch) {
			n, err := revokeCreatedBeforeScript.Run(ctx, s.c, []string{s.sessionBase()}, append([]any{unixCeil(before)}, batch...)...).Int()
			if err != nil {
				return total, wrap("吊销全部会话", err)
			}
			total += n
		}
		if cursor = next; cursor == 0 {
			return total, nil
		}
	}
}
