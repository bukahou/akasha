package session

import "time"

// RotateOutcome 一次轮换的结果: 「重放」与「已登出」的分水岭。
//
// 两者在存储层看都是「没有匹配的有效行」, 处置却相反:
//
//	重放   (这条会话用过的令牌, 会话还有效) → 吊销该用户全部会话 (把拿着偷来令牌的一方踢出去)
//	已登出 (会话已失效, 不论拿的是哪一张) → 只拒绝这一次 (吊销全部 = 把用户自己踢出去)
//
// 用 bool 表达必然二选一, 选错哪边都有代价。
type RotateOutcome int

const (
	// RotateUnknown 这个哈希查无来历 (从不存在, 或行已清理)。占零值位: 实现忘了赋值时,
	// 后果是拒绝这一次, 而不是吊销该用户全部会话。
	RotateUnknown RotateOutcome = iota
	// RotateRotated 轮换成功。
	RotateRotated
	// RotateReplayed 这条会话更早用过的令牌: 家族对得上, 却既不是当前的也不是刚换掉的那一张。
	// 真实的失窃形态正是这样: 一方先用掉 R1 (R1→R2→R3…), 另一方随后拿着 R1 来。
	RotateReplayed
	// RotateRevoked 会话已失效 (登出、被登出、过期), 拿来的是它的哪一张都算。正常事件, 不是重放: 失效的会话没有可踢的一方,
	// 当成重放的话, 一张早就处置过的旧令牌每来一次就把本人重新登录的会话踢掉一次。
	RotateRevoked
	// RotateJustReplaced 命中上一个哈希: 刚换掉的那一张。也是重放, 除非在重用宽限期内 (客户端没收到上一次的响应就重试);
	// 与 RotateReplayed 分开, 宽限期才只宽限这一张。
	RotateJustReplaced
)

func (o RotateOutcome) String() string {
	switch o {
	case RotateRotated:
		return "rotated"
	case RotateReplayed:
		return "replayed"
	case RotateRevoked:
		return "revoked"
	case RotateJustReplaced:
		return "just_replaced"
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
	// ActionGraceReissue 刚被轮换掉的旧令牌在重用宽限期内又来了 (客户端没收到上一次的响应就重试):
	// 不算重放, 按同一会话的当前状态再发一次 (refresh 再轮换一次)。
	ActionGraceReissue
)

// OnRotate 轮换结果 → 处置。grace 为 0 (默认) 时没有宽限期; rotatedAt 是那条会话上一次轮换的时刻
// (只在 RotateJustReplaced 时有意义; 零值 = 存储不知道, 按重放处理)。
//
// 宽限期的代价: 期间偷到旧令牌的一方能和合法客户端「分叉」(各拿到一张), 到没被认作当前的那一方下一次续期时才发现,
// 所以默认关、开也要短。
// 判据用 Before (严格小于): 刚好到宽限期的那一刻起就按重放处理。
func OnRotate(outcome RotateOutcome, rotatedAt, now time.Time, grace time.Duration) Action {
	switch outcome {
	case RotateRotated:
		return ActionProceed
	case RotateReplayed:
		return ActionRevokeAll
	case RotateJustReplaced:
		if grace > 0 && !rotatedAt.IsZero() && !now.Before(rotatedAt) && now.Before(rotatedAt.Add(grace)) {
			return ActionGraceReissue
		}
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
