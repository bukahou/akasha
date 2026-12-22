package localaccount

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/admission"
)

// Admission 准入: 本地注册与上游首次建号共用的「这个人准不准建号」。返回 nil 表示放行。
// 管理员建号不过准入 (管理员的权限本身就是那个决定), 但留事件。
type Admission = admission.Admission

// AdmitRequest 准入判定的输入: 只带两条入口都有的东西。
type AdmitRequest = admission.Request

// AdmitAll 显式选择「谁都能注册」。
func AdmitAll() Admission { return admission.All() }

// AdmitNone 拒绝一切。
func AdmitNone() Admission { return admission.None() }

// AdmitEmailDomains 只放行邮箱域名在名单里的 (精确匹配, 不分大小写; 子域名不算)。
// 名单为空、或有一项不像域名时返回错误: 空名单被误读成放行, 会让「配置写漏了」变成「门大开着」。
func AdmitEmailDomains(domains ...string) (Admission, error) {
	if len(domains) == 0 {
		return nil, errors.New("准入的邮箱域名名单为空")
	}
	for _, d := range domains {
		d = strings.TrimPrefix(strings.TrimSpace(d), "@")
		if d == "" || strings.ContainsAny(d, "@ \t*") || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("准入的邮箱域名 %q 不合法", d)
		}
	}
	return admission.EmailDomains(domains...), nil
}

// AdmissionFunc 让一个函数直接充当 Admission。
type AdmissionFunc func(ctx context.Context, req AdmitRequest) error

// Admit 实现 Admission。
func (f AdmissionFunc) Admit(ctx context.Context, req AdmitRequest) error { return f(ctx, req) }

// AdmitUpstream 把 adm 适配成 account.Policy.Admit 的签名 (并排用第三方登录入口时交给 sociallogin.Config.Policy.Admit:
// 第三方账号首次建号与本地注册用同一份准入, 两种账号照样不互通):
// 准入返回错误时不准建号。上游没说邮箱验证过时不把邮箱交给准入 (否则一个没验证的邮箱就能冒充名单里的域名)。
// 资料这次没取全 (UpstreamIdentity.ProfileIncomplete) 时邮箱也是空的, 一样不准; 这种情况库不说成「不准」,
// 而是让用户稍后重试 (account.ErrProfileUnavailable)。
func AdmitUpstream(adm Admission) func(ctx context.Context, id account.UpstreamIdentity) bool {
	return func(ctx context.Context, id account.UpstreamIdentity) bool {
		req := AdmitRequest{Provider: id.Provider, Subject: id.Subject}
		if id.EmailVerified {
			req.Email = id.Email
		}
		return adm.Admit(ctx, req) == nil
	}
}
