package main

import (
	"context"

	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/pkg/idp"
)

// databaseCheck 就绪检查: 数据库真的回话 (对连接池里的一条连接发 ping, 没有空闲连接时
// 现建一条)。时限是就绪检查整体的时限 (server.Health)。
func databaseCheck(db *gorm.DB) server.Check {
	return server.Check{Name: "database", Probe: func(ctx context.Context) error {
		return storage.PingContext(ctx, db)
	}}
}

// readinessChecks 身份内核的就绪检查项 (签名公钥在公布的公钥集里、各上游能不能用) → 健康探针的检查项。
func readinessChecks(engine *idp.Engine) []server.Check {
	var checks []server.Check
	for _, c := range engine.Readiness() {
		checks = append(checks, server.Check{Name: c.Name, Optional: c.Optional, Probe: c.Probe})
	}
	return checks
}
