package idp

import (
	"context"
	"errors"
)

// ReadinessCheck 一项就绪检查。Optional 的没通过时实例照样就绪, 只在结果里标明 (只影响部分功能)。
type ReadinessCheck struct {
	Name     string
	Optional bool
	Probe    func(ctx context.Context) error
}

// Readiness 就绪检查项: 当前签名公钥在公布的公钥集里; 各上游现在能不能用 (非必需项:
// 上游没就绪只影响用它登录, /token、/jwks、/userinfo 不依赖它)。
func (e *Engine) Readiness() []ReadinessCheck {
	checks := []ReadinessCheck{signingKeyCheck(e.signer.Kid(), e.keySet)}
	for _, p := range e.upstream {
		checks = append(checks, ReadinessCheck{Name: "upstream-" + p.Name(), Optional: true, Probe: func(context.Context) error {
			return p.Ready()
		}})
	}
	return checks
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
func signingKeyCheck(kid string, keys publishedKeys) ReadinessCheck {
	return ReadinessCheck{Name: "signing-key", Probe: func(context.Context) error {
		if !keys.Publishes(kid) {
			return errSigningKeyNotPublished
		}
		return nil
	}}
}
