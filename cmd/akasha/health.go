package main

import (
	"context"
	"errors"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage"
)

// databaseCheck 就绪检查: 数据库真的回话 (对连接池里的一条连接发 ping, 没有空闲连接时
// 现建一条)。时限是就绪检查整体的时限 (server.Health)。
func databaseCheck(db *gorm.DB) server.Check {
	return server.Check{Name: "database", Probe: func(ctx context.Context) error {
		return storage.PingContext(ctx, db)
	}}
}

// publishedKeys 在用公钥集里查得到哪些 kid (keys.ActiveKeySet)。
type publishedKeys interface {
	Publishes(kid string) bool
}

var errSigningKeyNotPublished = errors.New("当前签名公钥不在公布的公钥集里, 签出的令牌下游验不过")

// signingKeyCheck 就绪检查: 当前签名私钥的公钥在公布的公钥集 (/jwks) 里。
//
// 不在 = 本实例签出的每一张令牌下游都验不过 —— 例如以数据库为准时, 这把公钥在
// signing_keys 里被标成了停用, 刷新后它就从 /jwks 消失了。这样的实例不该接流量。
// 私钥本身在启动时已加载 (加载失败进程起不来), 不必再查。
func signingKeyCheck(kid string, keys publishedKeys) server.Check {
	return server.Check{Name: "signing-key", Probe: func(context.Context) error {
		if !keys.Publishes(kid) {
			return errSigningKeyNotPublished
		}
		return nil
	}}
}
