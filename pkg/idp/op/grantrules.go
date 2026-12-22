package op

import (
	"context"
	"log/slog"
	"time"
)

// Grants 授权记录的判定, 架在 GrantRecords (只管存取) 之上: 授权码只能用一次、
// 已用过的凭证再出现即重放 (作废整组)、过期即无效、核对不通过不消费。
//
// 一次兑换或续期分两步: 先核对 (CheckCode、CheckRefresh, 只读), 签好令牌, 最后落定 (SettleCode、SettleRefresh:
// 作废旧的与登记新的是存储里的一个动作)。核对与落定之间的任何一步失败, 旧的那张都没动, 客户端拿它重试照样成;
// 落定失败则签好的令牌不交出去。
//
// Service 经它兑换授权码、滚动刷新与处理撤销接口; NewService 从调用方给的 GrantRecords 造出它,
// 应用接入时不直接用它。导出是为了契约测试 (optest): 任何一种存储实现都要和这套判定
// 合起来跑同一组断言。
type Grants struct {
	records GrantRecords
	reuse   RefreshReuse
	logger  *slog.Logger
}

// NewGrants opts 有 WithLogger 与 WithRefreshReuse。
func NewGrants(records GrantRecords, opts ...Option) *Grants {
	o := collectOptions(opts)
	return &Grants{records: records, reuse: o.reuse, logger: o.logger}
}

// CheckCode 核对一张授权码, 返回签发时的记录; 不消费它 (见 SettleCode)。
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
// 之后带对参数重试, 不会被当成重放。
//
// 查询本身出错时返回那个错误, 不当成"不存在" (那会把故障报成请求方的错, 也会跳过重放判定)。
func (g *Grants) CheckCode(ctx context.Context, code string, verify func(*AuthCode) error) (*AuthCode, error) {
	ac, err := g.findCode(ctx, HashOpaque(code))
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
	return ac, nil
}

// SettleCode 消费核对过的授权码 ac, 同时登记由它签出的第一张 refresh (next; nil = 这次授权不签 refresh)。
// 返回 nil 才算换成了。
//
// 没标上说明核对之后被别的请求抢先消费了 (或恰好过期), 重查一次定性: 抢先的那一次已经连同它的 refresh 一起
// 写进去了 (一个动作), 所以这时作废整组不会漏掉它。
func (g *Grants) SettleCode(ctx context.Context, ac *AuthCode, next *RefreshToken) error {
	won, err := g.records.ExchangeCode(ctx, ac.CodeHash, time.Now(), next)
	if err != nil {
		return err
	}
	if won {
		ac.Consumed = true
		return nil
	}
	again, err := g.findCode(ctx, ac.CodeHash)
	if err != nil {
		return err
	}
	if again.Consumed {
		return g.codeReplayed(ctx, again)
	}
	return ErrCodeInvalid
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
