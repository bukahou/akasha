package op

import (
	"context"
	"log/slog"
	"time"
)

// ClientExpirer 作废一个客户端名下的全部授权。GrantRecords 的实现可以另外实现它; 契约测试是 optest.RunClientExpirer。
//
// 开着按网址认客户端时用得上: 那个网址上现在放的是别人的说明文件, 之前签给它的不能再用
// (draft-ietf-oauth-client-id-metadata-document §6.1)。
type ClientExpirer interface {
	// ExpireClient 这个客户端名下 (不论哪个用户、哪个资源) 还有效的授权码与 refresh 在 now 过期, 登记着的访问令牌一起作废,
	// 在一个事务里; 返回 refresh 的条数。
	ExpireClient(ctx context.Context, clientID string, now time.Time) (int64, error)
}

// eventClientMismatch 留痕日志的事件名: 说明文件写的是别的网址。
const eventClientMismatch = "client_metadata.owner_mismatch"

// clientExpiryTimeout 作废一个客户端名下全部授权最多做多久。
const clientExpiryTimeout = 10 * time.Second

// MismatchedClientExpirer 给 clientmeta.Options.OnMismatch 用: 作废这个客户端名下的全部授权。
//
// 不随请求取消。失败只留痕, 不影响这次请求 (它本来就要被拒), 下一次再取到时再试; records 没有实现 ClientExpirer 时同样留痕。
func MismatchedClientExpirer(records GrantRecords, logger *slog.Logger) func(ctx context.Context, clientID string) {
	return func(ctx context.Context, clientID string) {
		log := logger
		if log == nil {
			log = slog.Default()
		}
		expirer, ok := records.(ClientExpirer)
		if !ok {
			log.ErrorContext(ctx, "客户端的说明文件写的是别的网址, 但存储没有实现 ClientExpirer, 签给它的令牌没有作废", "event", eventClientMismatch, "client_id", clientID)
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), clientExpiryTimeout)
		defer cancel()
		expired, err := expirer.ExpireClient(ctx, clientID, time.Now())
		if err != nil {
			log.ErrorContext(ctx, "客户端的说明文件写的是别的网址, 作废签给它的令牌失败", "event", eventClientMismatch, "client_id", clientID, "err", err)
			return
		}
		if expired > 0 {
			log.WarnContext(ctx, "客户端的说明文件写的是别的网址, 已作废签给它的全部令牌", "event", eventClientMismatch, "client_id", clientID, "refresh_expired", expired)
		}
	}
}
