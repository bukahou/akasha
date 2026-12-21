// Package readiness 就绪检查项的类型: 身份内核的 Engine 与第三方登录入口给出的是同一种, 宿主的就绪端点一并处理。
package readiness

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// Check 一项就绪检查。Optional 的没通过时实例照样就绪, 只在结果里标明 (只影响部分功能)。
type Check struct {
	Name     string
	Optional bool
	Probe    func(ctx context.Context) error
}

// UpstreamChecks 各上游现在能不能用, 顺序与 providers 相同: 名字是 upstream-<上游名>, 都是非必需项
// (某个上游没就绪只影响用它登录)。
func UpstreamChecks(providers []federation.Provider) []Check {
	checks := make([]Check, 0, len(providers))
	for _, p := range providers {
		checks = append(checks, Check{Name: "upstream-" + p.Name(), Optional: true, Probe: func(context.Context) error {
			return p.Ready()
		}})
	}
	return checks
}
