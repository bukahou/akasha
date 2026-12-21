package localaccount

import (
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
)

// methodTraits 每种认证方式算哪一类因素、单独能到几级、对应的 amr (RFC 8176)。
// 「有哪些方式、各算什么」只在这里写一次; 等级与 amr 的组合规则在 internal/flow。
var methodTraits = map[MethodKind]struct {
	class flow.Class
	level int
	amr   []string
}{
	MethodPassword: {flow.ClassKnowledge, flow.LevelOne, []string{"pwd"}},
	// 邮箱验证码不算认证因素 (NIST、ASVS): 单独只到一级, 也不与别的凑成二级, 不进 amr
	MethodEmailCode:    {flow.ClassNone, flow.LevelOne, nil},
	MethodTOTP:         {flow.ClassPossession, flow.LevelOne, []string{"otp"}},
	MethodRecoveryCode: {flow.ClassPossession, flow.LevelOne, nil},
	// passkey: 带用户验证时到二级, amr 是 hwk / swk 加 user —— 第二阶段按登记时的信息算
	MethodPasskey: {flow.ClassPossession, flow.LevelOne, nil},
}

// factorOf 一次用 kind 方式完成的认证。
func factorOf(kind MethodKind, at time.Time) flow.Factor {
	t := methodTraits[kind]
	return flow.Factor{Method: string(kind), Class: t.class, Level: t.level, AMR: slices.Clone(t.amr), At: at}
}

// authenticationOf 走完的流程 → 认证结果。
func authenticationOf(r flow.Result) *Authentication {
	methods := make([]MethodKind, 0, len(r.Methods))
	for _, m := range r.Methods {
		methods = append(methods, MethodKind(m))
	}
	return &Authentication{UserID: r.UserID, At: r.At, Methods: methods, AMR: r.AMR, Level: AssuranceLevel(r.Level)}
}
