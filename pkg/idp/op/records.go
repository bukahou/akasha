package op

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// 授权记录与 pairwise 映射的记录类型、两种凭证的错误, 以及凭证明文到存储键的换算。
// 存放由调用方实现 (GrantRecords、PairwiseSubStore); 类型上的列名标记给按列映射的实现用。

// AuthCode 对应 auth_codes 表 — 事务①的断点快照。
type AuthCode struct {
	ID            int64     `gorm:"column:id;primaryKey"`
	CodeHash      string    `gorm:"column:code_hash"`
	ClientID      string    `gorm:"column:client_id"`
	UserID        int64     `gorm:"column:user_id"`
	RedirectURI   string    `gorm:"column:redirect_uri"`
	Scope         string    `gorm:"column:scope"`
	Nonce         string    `gorm:"column:nonce"`
	PKCEChallenge string    `gorm:"column:pkce_challenge"`
	ExpiresAt     time.Time `gorm:"column:expires_at"`
	Consumed      bool      `gorm:"column:consumed"`
	// AuthTime 用户完成认证的时刻 (OIDC Core §2 auth_time)。
	// nil = 这一列出现之前签发的授权码, 时刻未知。
	AuthTime *time.Time `gorm:"column:auth_time"`
	// Resource 给哪个资源的授权 (RFC 8707)。空 = 普通登录;
	// 这一列出现之前签发的 (库里是 NULL) 读出来也是空串。
	Resource string `gorm:"column:resource"`
}

func (AuthCode) TableName() string { return "auth_codes" }

// RefreshToken 对应 refresh_tokens 表。
type RefreshToken struct {
	ID        int64  `gorm:"column:id;primaryKey"`
	TokenHash string `gorm:"column:token_hash"`
	// FamilyID 令牌家族 = 签发这条链的原始 auth_code 的 code_hash。
	// 滚动刷新时由父 token 继承, 使整条链可被一次性连坐撤销。
	FamilyID string `gorm:"column:family_id"`
	UserID   int64  `gorm:"column:user_id"`
	ClientID string `gorm:"column:client_id"`
	// Scope 原始授权范围, 滚动刷新时原样继承。
	// RFC 6749 §6: 刷新出的 token 其范围不得超过原始授权。
	Scope     string    `gorm:"column:scope"`
	ExpiresAt time.Time `gorm:"column:expires_at"`
	Revoked   bool      `gorm:"column:revoked"`
	// AuthTime 这条链最初那次认证的时刻, 滚动刷新时原样继承 (OIDC Core §12.2)。
	// nil = 时刻未知。
	AuthTime *time.Time `gorm:"column:auth_time"`
	// FamilyStartedAt 这条链第一次签发的时刻, 滚动刷新时原样继承; 总寿命从它算起。
	// nil = 这一列出现之前签发的, 起始时间未知。
	FamilyStartedAt *time.Time `gorm:"column:family_started_at"`
	// Resource 这条链给哪个资源 (RFC 8707), 滚动刷新时原样继承。空 = 普通登录 (含库里的 NULL)。
	Resource string `gorm:"column:resource"`
}

func (RefreshToken) TableName() string { return "refresh_tokens" }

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
)

// PairwiseSubRecord 对应 pairwise_subs 表 —— sub 的反查映射。
type PairwiseSubRecord struct {
	ID       int64  `gorm:"column:id;primaryKey"`
	ClientID string `gorm:"column:client_id"`
	Sub      string `gorm:"column:sub"`
	UserID   int64  `gorm:"column:user_id"`
}

func (PairwiseSubRecord) TableName() string { return "pairwise_subs" }

// HashOpaque 凭证明文 (授权码、refresh) → 存储里的键: SHA-256 的十六进制。
// 存储只存它, 不存明文; 签发与存储实现用这同一个函数。
func HashOpaque(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}
