package op

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
)

// refresh 的判定: 核对、落定、重放、重用宽限、撤销。

// MaxRefreshReuseGrace 续期重用宽限期的上限。
const MaxRefreshReuseGrace = refreshreuse.MaxGrace

// CheckRefreshReuseGrace 重用宽限期合不合法: 0 (不开), 或 1 秒到 MaxRefreshReuseGrace。
func CheckRefreshReuseGrace(grace time.Duration) error { return refreshreuse.CheckGrace(grace) }

// RefreshReuse 续期的重用宽限: 刚换掉的那一张在宽限期内又来, 交回已经发过的同一张, 不当重放。
// 零值 = 不开 (默认); 开着的由 NewRefreshReuse 构造。规则见 internal/refreshreuse。
type RefreshReuse struct {
	grace time.Duration
	key   []byte
}

// NewRefreshReuse grace 是从换掉的那一刻算起多久之内算宽限 (1 秒到 MaxRefreshReuseGrace; 0 = 不开, 这时不看 key);
// key 是派生下一张 refresh 的服务端密钥, 至少 32 字节。换密钥那一刻正在宽限期内的重试对不上, 按重放处理。
func NewRefreshReuse(grace time.Duration, key []byte) (RefreshReuse, error) {
	if err := refreshreuse.CheckGrace(grace); err != nil || grace == 0 {
		return RefreshReuse{}, err
	}
	if len(key) < refreshreuse.MinKeyBytes {
		return RefreshReuse{}, fmt.Errorf("%w: 派生 refresh 的密钥至少 %d 字节", refreshreuse.ErrGrace, refreshreuse.MinKeyBytes)
	}
	return RefreshReuse{grace: grace, key: bytes.Clone(key)}, nil
}

// WithRefreshReuse 用于 NewService 与 NewGrants。
func WithRefreshReuse(r RefreshReuse) Option { return func(o *options) { o.reuse = r } }

// CheckRefresh 核对一张 refresh (滚动刷新的前半步), 返回它的记录; 不作废它 (见 SettleRefresh)。
//
// 与 CheckCode 同序同理, "已吊销的 token 又被使用"是重放信号 —— 而且是最典型的
// 泄漏形态: 攻击者窃得 refresh 抢先用掉, 合法用户随后使用被拒。若只是拒绝,
// 系统等于"挡住了受害者、放过了攻击者", 且无人察觉。所以撤销整个令牌家族。是哪个客户端拿来的不影响结论 (同 CheckCode)。
//
// ⚠️ 已知取舍: 客户端并发刷新或网络重试也会撞上这条判定, 导致整条链被撤销、
// 用户需要重新登录。RFC 9700 讨论过这个误报, 结论是宁可误伤 —— 无法从服务端
// 区分"重试"与"窃取", 而放过后者的代价高得多。要接住这两种情况就开重用宽限 (RefreshReuse):
// 刚换掉的那一张在宽限内、下一张还没被用过、核对也通过, 返回它的记录 (Revoked 为 true), 由 SettleRefresh 收尾。
func (g *Grants) CheckRefresh(ctx context.Context, token string, verify func(*RefreshToken) error) (*RefreshToken, error) {
	rt, err := g.findRefresh(ctx, HashOpaque(token))
	if err != nil {
		return nil, err
	}
	if rt.Revoked {
		live, err := g.successorLive(ctx, rt, HashOpaque(g.deriveNext(token)))
		if err != nil {
			return nil, err
		}
		// 核对不通过的不给宽限: 用过的凭证出现在别处, 照旧是重放
		if !live || verify(rt) != nil {
			return nil, g.refreshReplayed(ctx, rt)
		}
		return rt, nil
	}
	if !rt.ExpiresAt.After(time.Now()) {
		return nil, errRefreshExpired
	}
	if err := verify(rt); err != nil {
		return nil, err
	}
	return rt, nil
}

// NextRefreshToken 取代 presented 的下一张 refresh 的明文: 重用宽限开着时由它算出 (同一张再来, 算出的就是同一张),
// 没开时是随机数。
func (g *Grants) NextRefreshToken(presented string) (string, error) {
	if g.reuse.grace > 0 {
		return g.deriveNext(presented), nil
	}
	return randomOpaque()
}

// deriveNext 宽限开着时下一张的明文; 没开时没有意义 (successorLive 先看开没开)。
func (g *Grants) deriveNext(presented string) string {
	return hex.EncodeToString(refreshreuse.Derive(g.reuse.key, "refresh-token", presented))
}

// SettleRefresh 作废核对过的 rt, 同时登记取代它的 next (nil = 不再续发)。返回 nil 才算换成了。
//
// 没换上说明核对之后被别的请求抢先换掉了 (或恰好过期), 重查一次定性。抢先的那一次作废旧的与登记新的是一个动作,
// 所以这时作废整组不会漏掉它登记的那一张。在宽限之内的例外: 抢先登记的就是 next 自己, 两边交出去的是同一张。
func (g *Grants) SettleRefresh(ctx context.Context, rt, next *RefreshToken) error {
	_, err := g.settleRefresh(ctx, rt, next, nil)
	return err
}

// settleRefresh 同 SettleRefresh, 另在同一个动作里登记随机串访问令牌 access (nil = 没有要登记的)。
// reused 为 true = 在宽限之内, 什么都没登记: 交出去的是之前登记过的那一张 (连同它的访问令牌)。
func (g *Grants) settleRefresh(ctx context.Context, rt, next *RefreshToken, access *AccessToken) (reused bool, err error) {
	if !rt.Revoked {
		won, err := g.rotateRefresh(ctx, rt.TokenHash, time.Now(), next, access)
		if err != nil {
			return false, err
		}
		if won {
			rt.Revoked = true
			return false, nil
		}
		if rt, err = g.findRefresh(ctx, rt.TokenHash); err != nil {
			return false, err
		}
		if !rt.Revoked {
			return false, errRefreshExpired
		}
	}
	if next != nil {
		live, err := g.successorLive(ctx, rt, next.TokenHash)
		if err != nil {
			return false, err
		}
		if live {
			g.log().InfoContext(ctx, "重用宽限内又来续期, 交回同一张 refresh", "event", eventRefreshReuseGrace, "client_id", rt.ClientID)
			return true, nil
		}
	}
	return false, g.refreshReplayed(ctx, rt)
}

// successorLive 已吊销的 rt 还在不在宽限内, 而且取代它的 (哈希是 nextHash) 就是同一组里现在能用的那一张。
// 下一张已经被用过、被撤销、过期, 或不是由它算出来的, 都不算。
func (g *Grants) successorLive(ctx context.Context, rt *RefreshToken, nextHash string) (bool, error) {
	now := time.Now()
	if rt.ReplacedAt == nil || !refreshreuse.Within(*rt.ReplacedAt, now, g.reuse.grace) {
		return false, nil
	}
	next, err := g.records.FindRefresh(ctx, nextHash)
	if err != nil {
		return false, err
	}
	return next != nil && next.FamilyID == rt.FamilyID && !next.Revoked && next.ExpiresAt.After(now), nil
}

// findRefresh 按哈希取 refresh。没有返回 ErrRefreshInvalid; 查询出错返回那个错误。
func (g *Grants) findRefresh(ctx context.Context, hash string) (*RefreshToken, error) {
	rt, err := g.records.FindRefresh(ctx, hash)
	if err != nil {
		return nil, err
	}
	if rt == nil {
		return nil, errRefreshUnknown
	}
	return rt, nil
}

// refreshReplayed 已吊销的 refresh 又出现: 撤销整个令牌家族, 记安全事件。
func (g *Grants) refreshReplayed(ctx context.Context, rt *RefreshToken) error {
	return g.replayed(ctx, replay{
		kind: audit.TokenRefreshReplayDetected, msg: "检测到 refresh token 重放, 已撤销整个令牌家族",
		family: rt.FamilyID, clientID: rt.ClientID, resource: rt.Resource, err: ErrRefreshReplayed,
	})
}

// RevokeRefreshFamily 撤销接口 (RFC 7009) 用: 找到这张 refresh (不论状态), 交给 verify
// 核对归属, 通过后让它所在家族里仍有效的 refresh 立即过期, 返回这张的记录与过期条数。
// 查不到返回 ErrRefreshInvalid; verify 的错误原样返回, 什么都不动。
func (g *Grants) RevokeRefreshFamily(ctx context.Context, token string, verify func(*RefreshToken) error, now time.Time) (*RefreshToken, int64, error) {
	rt, err := g.findRefresh(ctx, HashOpaque(token))
	if err != nil {
		return nil, 0, err
	}
	if err := verify(rt); err != nil {
		return nil, 0, err
	}
	expired, err := g.expireChain(ctx, rt, now)
	return rt, expired, err
}

// consentWithdrawn 续期时发现同意已撤销: 让这一组立即过期, 返回 ErrConsentWithdrawn。
func (g *Grants) consentWithdrawn(ctx context.Context, rt *RefreshToken) error {
	ctx, cancel := revocationContext(ctx)
	defer cancel()
	expired, err := g.expireChain(ctx, rt, time.Now())
	if err != nil {
		return err
	}
	g.logConsentWithdrawn(ctx, "续期时同意已撤销, 拒绝并作废这一组", rt.ClientID, rt.Resource, expired)
	return ErrConsentWithdrawn
}

// expireChain 让 rt 所在家族里仍有效的 refresh 立即过期, 返回条数。
//
// 用过期而不是吊销: 已吊销的 refresh 再出现会被当成重放, 而客户端主动撤销、用户收回同意之后
// 再出示它不是安全事件。
//
// 过期时刻截到秒: 存储的时间列可能只存到秒, 带小数写进去会被进位成下一秒,
// 那一秒里凭证还算有效。过期的行照常由清理任务在保留期后删掉。
func (g *Grants) expireChain(ctx context.Context, rt *RefreshToken, now time.Time) (int64, error) {
	at := now.Truncate(time.Second)
	if rt.FamilyID == "" {
		// 没有家族标识的老记录: 只动它自己, 不波及别的同样没有标识的行
		return g.records.ExpireRefresh(ctx, rt.TokenHash, at)
	}
	return g.records.ExpireFamily(ctx, rt.FamilyID, at)
}
