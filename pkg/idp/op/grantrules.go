package op

import (
	"context"
	"log/slog"
	"time"
)

// Grants 授权记录的判定, 架在 GrantRecords (只管存取) 之上: 授权码只能用一次、
// 已用过的凭证再出现即重放 (作废整组)、过期即无效、核对不通过不消费。
//
// Service 经它兑换授权码、滚动刷新与处理撤销接口; NewService 从调用方给的 GrantRecords 造出它,
// 应用接入时不直接用它。导出是为了契约测试 (optest): 任何一种存储实现都要和这套判定
// 合起来跑同一组断言。
type Grants struct {
	records GrantRecords
	logger  *slog.Logger
}

// NewGrants opts 目前只有 WithLogger。
func NewGrants(records GrantRecords, opts ...Option) *Grants {
	return &Grants{records: records, logger: collectOptions(opts).logger}
}

// ConsumeCode 核对后原子消费一张授权码, 返回签发时的记录。
//
// 先读出记录定性, 只有"已消费"是安全事件:
//
//	code 不存在   → 无意义的请求
//	code 已消费   → ⚠️ 重放 (不论是否已过期)。同一张一次性票被用了两次, 说明它落到了第二个人手里
//	code 已过期   → 迟到的正常请求
//
// 重放触发 RFC 6819 §5.2.1.1 的要求: 撤销由这张 code 签发的全部 token。
// 只拒绝这一次是不够的 —— 攻击者手上那套已经换到的 token 仍然有效。重放的凭证不交给 verify。
// 不存在或已过期返回 ErrCodeInvalid, 不撤销任何东西。
//
// verify 核对归属、PKCE 等; 它返回的错误原样返回, 授权码不被消费 —— 核对没通过的请求
// 之后带对参数重试, 不会被当成重放。核对通过后用 ConsumeCodeIfFresh 消费, 标上了才算成功
// (一次性, 防并发双兑); 没标上说明核对期间被别的请求抢先消费了 (或恰好过期), 重查一次定性。
//
// 查询本身出错时返回那个错误, 不当成"不存在" (那会把故障报成请求方的错, 也会跳过重放判定)。
func (g *Grants) ConsumeCode(ctx context.Context, code string, verify func(*AuthCode) error) (*AuthCode, error) {
	hash := HashOpaque(code)
	ac, err := g.findCode(ctx, hash)
	if err != nil {
		return nil, err
	}
	if ac.Consumed {
		return nil, g.codeReplayed(ctx, ac)
	}
	if !ac.ExpiresAt.After(time.Now()) {
		return nil, ErrCodeInvalid
	}
	if err := verify(ac); err != nil {
		return nil, err
	}
	consumed, err := g.records.ConsumeCodeIfFresh(ctx, hash, time.Now())
	if err != nil {
		return nil, err
	}
	if !consumed {
		again, err := g.findCode(ctx, hash)
		if err != nil {
			return nil, err
		}
		if again.Consumed {
			return nil, g.codeReplayed(ctx, again)
		}
		return nil, ErrCodeInvalid
	}
	ac.Consumed = true
	return ac, nil
}

// findCode 按哈希取授权码。没有返回 ErrCodeInvalid; 查询出错返回那个错误。
func (g *Grants) findCode(ctx context.Context, hash string) (*AuthCode, error) {
	ac, err := g.records.FindCode(ctx, hash)
	if err != nil {
		return nil, err
	}
	if ac == nil {
		return nil, ErrCodeInvalid
	}
	return ac, nil
}

// codeReplayed 已消费的授权码又出现: 撤销它签出的整条 refresh 链, 记安全事件。
// 组号就是这张 code 的 hash。
func (g *Grants) codeReplayed(ctx context.Context, ac *AuthCode) error {
	revoked, err := g.revokeFamily(ctx, ac.CodeHash)
	if err != nil {
		return err
	}
	g.log().WarnContext(ctx, "检测到授权码重放, 已撤销该家族全部 refresh token",
		"client_id", ac.ClientID, "revoked_count", revoked)
	return ErrCodeReplayed
}

// ConsumeRefresh 核对后原子吊销一张 refresh (滚动刷新的前半步), 返回它的记录。
//
// 与 ConsumeCode 同序同理, "已吊销的 token 又被使用"是重放信号 —— 而且是最典型的
// 泄漏形态: 攻击者窃得 refresh 抢先用掉, 合法用户随后使用被拒。若只是拒绝,
// 系统等于"挡住了受害者、放过了攻击者", 且无人察觉。所以撤销整个令牌家族。
//
// ⚠️ 已知取舍: 客户端并发刷新或网络重试也会撞上这条判定, 导致整条链被撤销、
// 用户需要重新登录。RFC 9700 讨论过这个误报, 结论是宁可误伤 —— 无法从服务端
// 区分"重试"与"窃取", 而放过后者的代价高得多。
func (g *Grants) ConsumeRefresh(ctx context.Context, token string, verify func(*RefreshToken) error) (*RefreshToken, error) {
	hash := HashOpaque(token)
	rt, err := g.findRefresh(ctx, hash)
	if err != nil {
		return nil, err
	}
	if rt.Revoked {
		return nil, g.refreshReplayed(ctx, rt)
	}
	if !rt.ExpiresAt.After(time.Now()) {
		return nil, ErrRefreshInvalid
	}
	if err := verify(rt); err != nil {
		return nil, err
	}
	revoked, err := g.records.RevokeRefreshIfActive(ctx, hash, time.Now())
	if err != nil {
		return nil, err
	}
	if !revoked {
		again, err := g.findRefresh(ctx, hash)
		if err != nil {
			return nil, err
		}
		if again.Revoked {
			return nil, g.refreshReplayed(ctx, again)
		}
		return nil, ErrRefreshInvalid
	}
	rt.Revoked = true
	return rt, nil
}

// findRefresh 按哈希取 refresh。没有返回 ErrRefreshInvalid; 查询出错返回那个错误。
func (g *Grants) findRefresh(ctx context.Context, hash string) (*RefreshToken, error) {
	rt, err := g.records.FindRefresh(ctx, hash)
	if err != nil {
		return nil, err
	}
	if rt == nil {
		return nil, ErrRefreshInvalid
	}
	return rt, nil
}

// refreshReplayed 已吊销的 refresh 又出现: 撤销整个令牌家族, 记安全事件。
func (g *Grants) refreshReplayed(ctx context.Context, rt *RefreshToken) error {
	revoked, err := g.revokeFamily(ctx, rt.FamilyID)
	if err != nil {
		return err
	}
	g.log().WarnContext(ctx, "检测到 refresh token 重放, 已撤销整个令牌家族",
		"client_id", rt.ClientID, "revoked_count", revoked)
	return ErrRefreshReplayed
}

// revokeFamily 撤销一个令牌家族中所有仍然有效的 refresh, 返回撤销条数。
//
// 空组号什么都不做 (没有组号的旧记录不属于任何家族, 它的重放只作废它自己 —— 它在消费时
// 已经被吊销)。存储实现自己也守着这一条 (见 GrantRecords.RevokeFamily), 这里再守一次,
// 不把"别把空组号当成一个组"押在每个实现都写对上。
//
// ⚠️ 撤销不到已签发的 access_token —— 它是自包含的 JWT, 下游靠公钥离线验签,
// 本服务没有机会介入。这是 JWT 型 OP 的固有限制: 泄漏后的封堵窗口等于
// access_token 的 TTL。缩短 TTL 或引入 introspection 才能收窄, 两者各有代价, 当前接受这个窗口。
func (g *Grants) revokeFamily(ctx context.Context, familyID string) (int64, error) {
	if familyID == "" {
		return 0, nil
	}
	return g.records.RevokeFamily(ctx, familyID)
}

// RevokeRefreshFamily 撤销接口 (RFC 7009) 用: 找到这张 refresh (不论状态), 交给 verify
// 核对归属, 通过后让它所在家族里仍有效的 refresh 立即过期, 返回这张的记录与过期条数。
// 查不到返回 ErrRefreshInvalid; verify 的错误原样返回, 什么都不动。
//
// 用过期而不是吊销: 已吊销的 refresh 再出现会被当成重放, 而客户端主动撤销之后
// 再出示它不是安全事件。
//
// 过期时刻截到秒: 存储的时间列可能只存到秒, 带小数写进去会被进位成下一秒,
// 那一秒里凭证还算有效。过期的行照常由清理任务在保留期后删掉。
func (g *Grants) RevokeRefreshFamily(ctx context.Context, token string, verify func(*RefreshToken) error, now time.Time) (*RefreshToken, int64, error) {
	rt, err := g.findRefresh(ctx, HashOpaque(token))
	if err != nil {
		return nil, 0, err
	}
	if err := verify(rt); err != nil {
		return nil, 0, err
	}
	at := now.Truncate(time.Second)
	var expired int64
	if rt.FamilyID != "" {
		expired, err = g.records.ExpireFamily(ctx, rt.FamilyID, at)
	} else {
		// 没有家族标识的老记录: 只动它自己, 不波及别的同样没有标识的行
		expired, err = g.records.ExpireRefresh(ctx, rt.TokenHash, at)
	}
	return rt, expired, err
}
