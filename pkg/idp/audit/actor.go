package audit

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
)

type actorKey struct{}

// WithActor 把管理面的操作者 (应用自己的用户编号) 放进 ctx: 两个入口的管理面 (localaccount 的 Admin、sociallogin 的
// AdminDeleteAccount) 发的事件带上它 (Event.Actor)。应用宜在管理接口的中间件里放一次, 两个入口都认。
func WithActor(ctx context.Context, actor account.UserID) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// ActorFrom ctx 里的操作者; 没有时为空。
func ActorFrom(ctx context.Context) account.UserID {
	actor, _ := ctx.Value(actorKey{}).(account.UserID)
	return actor
}
