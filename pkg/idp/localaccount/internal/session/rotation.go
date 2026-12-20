package session

import "time"

// RotateOutcome 一次轮换的结果: 「重放」与「已登出」的分水岭。
//
// 两者在存储层看都是「没有匹配的有效行」, 处置却相反:
//
//	重放   (命中上一个哈希) → 吊销该用户全部会话 (把拿着偷来令牌的一方踢出去)
//	已登出 (命中当前哈希但会话已失效) → 只拒绝这一次 (吊销全部 = 把用户自己踢出去)
//
// 用 bool 表达必然二选一, 选错哪边都有代价。
type RotateOutcome int

const (
	// RotateUnknown 这个哈希查无来历 (从不存在, 或行已清理)。占零值位: 实现忘了赋值时,
	// 后果是拒绝这一次, 而不是吊销该用户全部会话。
	RotateUnknown RotateOutcome = iota
	// RotateRotated 轮换成功。
	RotateRotated
	// RotateReplayed 命中上一个哈希: 这个令牌已被换走过, 现在又有人拿它来换。
	// 真实的失窃形态正是这样: 攻击方先用掉 R1 (R1→R2), 合法客户端随后拿着 R1 来。
	RotateReplayed
	// RotateRevoked 命中当前哈希, 但会话已失效 (登出、被登出、过期)。正常事件, 不是重放。
	RotateRevoked
)

func (o RotateOutcome) String() string {
	switch o {
	case RotateRotated:
		return "rotated"
	case RotateReplayed:
		return "replayed"
	case RotateRevoked:
		return "revoked"
	default:
		return "unknown"
	}
}

// Action 门面对一次轮换结果要做的事。
type Action int

const (
	// ActionReject 拒绝这一次 (凭据无效), 别的都不动。零值: 漏了分支时最保守。
	ActionReject Action = iota
	// ActionProceed 轮换成功, 接着复查账号再交出新令牌。
	ActionProceed
	// ActionRevokeAll 重放: 拒绝这一次, 并吊销该用户全部会话。没有开关 —— 能关掉的安全机制,
	// 在需要它的那天一定还没开。代价是用户全部登出且不知道为什么, 所以必须发事件。
	ActionRevokeAll
)

// OnRotate 轮换结果 → 处置。
func OnRotate(outcome RotateOutcome) Action {
	switch outcome {
	case RotateRotated:
		return ActionProceed
	case RotateReplayed:
		return ActionRevokeAll
	default:
		return ActionReject
	}
}

// StaleAfterPasswordChange 会话建立于改口令之前 → 失效。
//
// 比的是会话的建立时刻, 不是最近一次轮换的时刻 (否则改口令后刷新一次就洗白了)。
// 用 Before 而不是「不晚于」: 改口令后为当前设备重签的会话与改口令时刻在秒精度的存储里总是落在同一秒,
// 「相等也算失效」会让每次改口令都以当场掉线收场。
func StaleAfterPasswordChange(sessionCreatedAt, passwordChangedAt time.Time) bool {
	return !passwordChangedAt.IsZero() && sessionCreatedAt.Before(passwordChangedAt)
}
