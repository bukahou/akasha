package op

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 授权记录的记录类型、两种凭证的错误, 以及凭证明文到存储键的换算。
// 存放由调用方实现 (GrantRecords): 记录类型不带任何存储的痕迹, 实现方用自己的行类型与它互转。

// AuthCode 一张授权码 —— 事务①的断点快照。
type AuthCode struct {
	ID            int64
	CodeHash      string
	ClientID      string
	UserID        account.UserID
	RedirectURI   string
	Scope         string
	Nonce         string
	PKCEChallenge string
	ExpiresAt     time.Time
	Consumed      bool
	// AuthTime 用户完成认证的时刻 (OIDC Core §2 auth_time)。
	// nil = 记录这一项之前签发的授权码, 时刻未知。
	AuthTime *time.Time
	// Resource 给哪个资源的授权 (RFC 8707)。空 = 普通登录;
	// 存储里没有这一项的旧记录读出来也是空串。
	Resource string
}

// RefreshToken 一张 refresh 令牌。
type RefreshToken struct {
	ID        int64
	TokenHash string
	// FamilyID 令牌家族 = 签发这条链的原始 auth_code 的 code_hash。
	// 滚动刷新时由父 token 继承, 使整条链可被一次性连坐撤销。
	FamilyID string
	UserID   account.UserID
	ClientID string
	// Scope 原始授权范围, 滚动刷新时原样继承。
	// RFC 6749 §6: 刷新出的 token 其范围不得超过原始授权。
	Scope     string
	ExpiresAt time.Time
	Revoked   bool
	// ReplacedAt 续期把它换掉的时刻 (RotateRefresh 写)。重用宽限从它算起。
	// nil = 不是续期换掉的 (还在用、被整组吊销), 或存储记录这一项之前换掉的。
	ReplacedAt *time.Time
	// AuthTime 这条链最初那次认证的时刻, 滚动刷新时原样继承 (OIDC Core §12.2)。
	// nil = 时刻未知。
	AuthTime *time.Time
	// FamilyStartedAt 这条链第一次签发的时刻, 滚动刷新时原样继承; 总寿命从它算起。
	// nil = 记录这一项之前签发的, 起始时间未知。
	FamilyStartedAt *time.Time
	// Resource 这条链给哪个资源 (RFC 8707), 滚动刷新时原样继承。空 = 普通登录 (含存储里没有这一项的旧记录)。
	Resource string
}

// 两种凭证各有各的错误 —— 日志与协议说明都按它区分, 复用一个变量会让
// refresh 失败时报"授权码无效", 排查的人直接被带偏。
//
// Replayed 与 Invalid 分开, 是因为两者的【安全含义】不同:
// Invalid 可能只是过期或手误, Replayed 则意味着有人手里握着一份本该作废的凭证 ——
// 后者要触发连坐撤销并记安全事件日志。对外仍统一为 invalid_grant, 不告诉调用方
// 我们识别出了重放 (那等于给攻击者反馈)。
var (
	ErrCodeInvalid     = errors.New("授权码无效或已使用")
	ErrCodeReplayed    = errors.New("授权码重放")
	ErrRefreshInvalid  = errors.New("refresh token 无效或已使用")
	ErrRefreshReplayed = errors.New("refresh token 重放")
	// ErrConsentWithdrawn 兑换或续期时用户已撤销同意。对外与「无效」同一句说明 (撤销时没作废掉的才走到这里)
	ErrConsentWithdrawn = errors.New("用户已撤销对这个客户端的同意")
	// errCodeConsentWithdrawn 同上, 兑换授权码时: 只为了对外说的是授权码
	errCodeConsentWithdrawn = fmt.Errorf("%w (兑换授权码)", ErrConsentWithdrawn)

	// 无效的几种情形: 只有日志分得开, 对外都是「无效」那一句
	errCodeUnknown            = fmt.Errorf("%w: 没有这一张", ErrCodeInvalid)
	errCodeExpired            = fmt.Errorf("%w: 已过期", ErrCodeInvalid)
	errCodeOfAnotherClient    = fmt.Errorf("%w: 签给了别的客户端", ErrCodeInvalid)
	errRefreshUnknown         = fmt.Errorf("%w: 没有这一张", ErrRefreshInvalid)
	errRefreshExpired         = fmt.Errorf("%w: 已过期", ErrRefreshInvalid)
	errRefreshOfAnotherClient = fmt.Errorf("%w: 签给了别的客户端", ErrRefreshInvalid)
)

// HashOpaque 凭证明文 (授权码、refresh) → 存储里的键: SHA-256 的十六进制。
// 存储只存它, 不存明文; 签发与存储实现用这同一个函数。
func HashOpaque(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}
