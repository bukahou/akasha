package op

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// stuckPurger 第一轮的数据库连接卡住 (只有 ctx 能叫停), 之后照常。
type stuckPurger struct{ rounds int }

func (p *stuckPurger) PurgeExpired(ctx context.Context, _ PurgeCutoffs) (int64, int64, error) {
	if p.rounds++; p.rounds == 1 {
		<-ctx.Done()
		return 0, 0, ctx.Err()
	}
	return 0, 0, nil
}

// 一轮清理卡住不能让之后的每一轮都不跑: 到了时限放弃这一轮, 下一轮照常。
func TestJanitor_卡住的一轮到时限放弃(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		purger := &stuckPurger{}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			NewJanitor(purger, time.Hour).Run(ctx)
		}()
		time.Sleep(purgeTimeout + janitorInterval + time.Minute)
		synctest.Wait()
		if purger.rounds < 2 {
			t.Errorf("卡住之后只跑了 %d 轮", purger.rounds)
		}
		cancel()
		<-done
	})
}
