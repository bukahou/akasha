package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 管理面: 不要求近期认证; 「谁能调」是应用的权限检查。操作者经 WithActor 放进 ctx, 管理面的事件带上它 (Actor)。

type actorKey struct{}

// WithActor 把管理面的操作者 (应用自己的用户编号) 放进 ctx: 管理面的方法发的事件带上它。
func WithActor(ctx context.Context, actor account.UserID) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// actorOf ctx 里的操作者; 没有时为空。
func actorOf(ctx context.Context) account.UserID {
	actor, _ := ctx.Value(actorKey{}).(account.UserID)
	return actor
}

// Methods 列出这个人的登录方式 (管理页显示「有没有口令、绑了哪些上游」)。停用的账号也列。
func (o *AdminOperations) Methods(ctx context.Context, userID account.UserID) ([]SignInMethod, error) {
	return o.a.methodsOf(ctx, userID)
}
