package localaccount

import (
	"context"
)

// Admit 准入判定 (自助注册的两步都先过它, 都只交邮箱: 名单外的人连验证码都收不到)。拒绝 → admission_denied (原因在错误链里)。应用的第三方登录要与本地注册
// 共用一份准入时, 用 AdmitUpstream 把 Config.Admission 接到它的建号判断上。
func (a *Accounts) Admit(ctx context.Context, req AdmitRequest) error {
	if err := a.cfg.Admission.Admit(ctx, req); err != nil {
		return wrapError(CodeAdmissionDenied, "准入拒绝", err)
	}
	return nil
}
