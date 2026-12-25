package idp

import (
	"context"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/internal/readiness"
)

// ReadinessCheck 一项就绪检查 (Name、Optional、Probe)。Optional 的没通过时实例照样就绪, 只在结果里标明 (只影响部分功能)。
// 与第三方登录入口 (sociallogin) 的就绪检查项是同一个类型。
type ReadinessCheck = readiness.Check

// Readiness 就绪检查项: 当前签名公钥在公布的公钥集里; 各上游现在能不能用 (非必需项:
// 上游没就绪只影响用它登录, /token、/jwks、/userinfo 不依赖它)。
func (e *Engine) Readiness() []ReadinessCheck {
	checks := []ReadinessCheck{signingKeyCheck(e.signer.Kid(), e.keySet)}
	return append(checks, readiness.UpstreamChecks(e.upstream)...)
}

// publishedKeys 在用公钥集里查得到哪些 kid (keys.ActiveKeySet)。
type publishedKeys interface {
	Publishes(kid string) bool
}

var errSigningKeyNotPublished = errors.New("当前签名公钥不在公布的公钥集里, 签出的令牌下游验不过")

// signingKeyCheck 就绪检查: 当前签名私钥的公钥在公布的公钥集 (/jwks) 里。
//
// 不在 = 本实例签出的每一张令牌下游都验不过, 这样的实例不该接流量。keys.ActiveKeySet 自己也守着这一条 (RequirePublished:
// 启动时不在就起不来, 刷新得到的一份里没有它就不换上、记错误日志), 所以运行中把这把公钥标成停用, 这一项不会变红, 要看日志。
func signingKeyCheck(kid string, keys publishedKeys) ReadinessCheck {
	return ReadinessCheck{Name: "signing-key", Probe: func(context.Context) error {
		if !keys.Publishes(kid) {
			return errSigningKeyNotPublished
		}
		return nil
	}}
}
