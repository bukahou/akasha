package session

import (
	"context"
	"errors"
	"time"
)

// EpochStore 吊销纪元: 每个用户一个时刻 T, 含义是「这个用户在 T 之前签发的 access 令牌一律失效」。
//
// 「没有纪元」与「查不了」必须分开: 前者是绝大多数请求的正常状态; 后者要计数, 否则存储挂掉之后
// 「立即生效」静默退化成「最长一个 access 有效期之后才生效」而表现与一切正常完全一样。
type EpochStore interface {
	// LoadEpoch 返回 (T, true, nil) = 纪元是 T; (零值, false, nil) = 没有纪元; err != nil = 查不了。
	LoadEpoch(ctx context.Context, key string) (time.Time, bool, error)
	// AdvanceEpoch 推进纪元, 只前进不后退: 已有 T1 时写更早的 T2 不起作用, 否则一次乱序的写
	// (封禁与改口令并发) 会把纪元往回拨, 让一批本该失效的令牌复活。
	AdvanceEpoch(ctx context.Context, key string, epoch time.Time) error
}

// IsRevoked iat 严格早于纪元才算失效; 相等不算 —— 为当前设备重签的那张令牌靠这一点存活。
func IsRevoked(issuedAt, epoch time.Time) bool { return issuedAt.Before(epoch) }

// NextSecond t 所在秒的下一秒起点。
func NextSecond(t time.Time) time.Time { return t.Truncate(time.Second).Add(time.Second) }

// EpochThrough 吊销「包括 at 这一秒在内」签发的全部令牌时要写的纪元 (= at 的下一秒起点)。
//
// iat 与纪元都是秒精度, 判定是 iat < 纪元: 若写 at 本身, 与 at 同一秒签发的令牌满足 iat == 纪元而幸存,
// 而且活满整个 access 有效期。所有吊销都推到下一秒起点; 需要保住的那张 (为当前设备重签的)
// 把它的 iat 也定到同一个时刻 (见 ReissueAt), 于是「保住自己」与「杀死别人」同时成立。
func EpochThrough(at time.Time) time.Time { return NextSecond(at) }

// ClockSkewAllowance 几台机器的时钟差在这么多以内时, 吊销仍挡得住之前签的全部令牌。
//
// 纪元取自做吊销的那台机器的时钟, iat 取自签发的那台: 前者慢 2 秒的话, 吊销之前那 2 秒里签的令牌 iat 不早于纪元, 会活到
// 有效期结束。所以签发时把 iat 往前放这么多 (IssuedAt), 会话的建立时刻与全站纪元比时同样留出这么多 (EstablishedAt、
// RevokedWithEveryone); 纪元本身不动 (它的值与先前的吊销纪元存储逐秒相同)。
//
// 代价: 令牌的 iat 比实际签发早这么多 —— 从 iat 起算有效期的应用, 令牌短这么多。取 5 秒: 对着同一个时间源校时的机器差在
// 毫秒级, 5 秒容得下偶尔的漂移, 又远小于一张 access 的有效期。时钟差得更多时, 吊销前签的令牌最多活到有效期结束。
const ClockSkewAllowance = 5 * time.Second

// IssuedAt 新 access 令牌的 iat: 现在往前放 ClockSkewAllowance; 读到的纪元更晚时取纪元 (刚吊销过之后签的, 否则当场失效;
// 纪元通常最多比现在晚一秒, 同一秒里连着吊销过几次的每次再晚一秒)。epochs 里的零值 = 没有纪元。
func IssuedAt(now time.Time, epochs ...time.Time) time.Time {
	at := now.Add(-ClockSkewAllowance)
	for _, e := range epochs {
		if e.After(at) {
			at = e
		}
	}
	return at
}

// RevokedWithEveryone 建立于 createdAt 的会话是否被「登出所有人」(全站纪元 global, 零值 = 没有) 一并登出。
func RevokedWithEveryone(createdAt, global time.Time) bool {
	return !global.IsZero() && createdAt.Before(EveryoneCutoff(global))
}

// EveryoneCutoff 全站纪元 global 之下, 建立得早于哪一刻的会话都算登出了 (EstablishedAt 与它对齐)。
func EveryoneCutoff(global time.Time) time.Time { return global.Add(ClockSkewAllowance) }

// EstablishedAt 新会话的建立时刻: 现在; 刚「登出所有人」之后几秒内建的抬到界限上, 否则下一次续期时会被当成那之前建的。
// 分得开的依据是读没读到全站纪元: 之前建的那时还没有它。
func EstablishedAt(now, global time.Time) time.Time {
	if RevokedWithEveryone(now, global) {
		return EveryoneCutoff(global)
	}
	return now
}

// ReissueAt 吊销之后为当前设备重签时, 新令牌的 iat 要用的时刻 —— 与 EpochThrough(at) 同一个算式,
// 两处若各写各的, 一旦有人改了其中一个 (比如改成毫秒精度), 重签的令牌就会当场作废。
func ReissueAt(at time.Time) time.Time { return EpochThrough(at) }

// GlobalKey 全站纪元 (「登出所有人」) 在纪元存储里的键: 空串。用户编号不会是空串 (account.UserID 的
// 空串 = 没有), 所以它与任何用户都不撞; 反过来, 按用户读写纪元的入口都先拒绝空的用户编号,
// 免得一个漏填的编号把所有人登出。
const GlobalKey = ""

// ErrNoUser 按用户读写纪元时用户编号是空的。
var ErrNoUser = errors.New("用户编号为空")

// Check 判定 userID 的一张 iat 为 issuedAt 的令牌此刻是否已被吊销: 该用户的纪元与全站纪元取较晚者。
//
// store 为 nil (没接纪元) 时永远不算吊销, 返回 nil 错误; 查不了时返回 (false, err):
// 调用方放行 (fail-open: 存储抖动不能变成全站掉线) 并留下可计数的降级信号。没有纪元不是错误。
// 两个纪元里能读到的那个照样生效: 用户的读不到时, 全站的仍然判。
func Check(ctx context.Context, store EpochStore, userID string, issuedAt time.Time) (bool, error) {
	if userID == GlobalKey {
		return false, ErrNoUser
	}
	if store == nil {
		return false, nil
	}
	var errs []error
	for _, key := range []string{userID, GlobalKey} {
		epoch, found, err := store.LoadEpoch(ctx, key)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if found && IsRevoked(issuedAt, epoch) {
			return true, nil
		}
	}
	return false, errors.Join(errs...)
}

// RevokeUser 吊销 userID 在 at 这一秒及之前签发的全部令牌, 返回推到的纪元: at 的下一秒起点; 已有的纪元不早于它时再晚一秒。
// 出错时返回零值 (可能推到了, 也可能没有: 再调一次不碍事)。
func RevokeUser(ctx context.Context, store EpochStore, userID string, at time.Time) (time.Time, error) {
	if userID == GlobalKey {
		return time.Time{}, ErrNoUser
	}
	return advanceThrough(ctx, store, userID, at)
}

// RevokeEveryone 吊销所有人在 at 这一秒及之前签发的全部令牌 (全站纪元), 返回推到的纪元 (同 RevokeUser)。
func RevokeEveryone(ctx context.Context, store EpochStore, at time.Time) (time.Time, error) {
	return advanceThrough(ctx, store, GlobalKey, at)
}

// advanceThrough 推进一个纪元。已有的纪元不早于这次要推到的 (同一秒里已经吊销过一次) 时再晚一秒: 上一次之后签出的令牌 iat 定在
// 已有的纪元上, 推到同一刻它们就幸存了。先读后推不会漏: 调用方先踢会话、再到这里, 签发的一方在建会话之前读纪元 —— 要挡的令牌
// 是按读之前就有的纪元签的。读不到已有的时照样推到下一秒起点, 再报错。
func advanceThrough(ctx context.Context, store EpochStore, key string, at time.Time) (time.Time, error) {
	epoch := EpochThrough(at)
	current, found, loadErr := store.LoadEpoch(ctx, key)
	if loadErr == nil && found && !current.Before(epoch) {
		epoch = NextSecond(current)
	}
	if err := errors.Join(loadErr, store.AdvanceEpoch(ctx, key, epoch)); err != nil {
		return time.Time{}, err
	}
	return epoch, nil
}
