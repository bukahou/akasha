package storage

import (
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// # 表的行类型
//
// 库里的记录类型 (account.User、op.AuthCode 等) 不带任何存储的痕迹; 表名、列名、
// GORM 的自动时间戳都在这里的行类型上, 进出数据库时与库的类型互转。
// 字段与库的类型一一相同的, 用 Go 的结构体类型转换 (字段对不上时编译不过);
// 不同的 (用户的状态) 写明确的转换函数。

// userRow users 表。
type userRow struct {
	ID            int64     `gorm:"column:id;primaryKey"`
	InternalID    string    `gorm:"column:internal_id"`
	Username      string    `gorm:"column:username"`
	Email         string    `gorm:"column:email"` // 空串时存储实现不写这一列 → DB 落 NULL
	EmailVerified bool      `gorm:"column:email_verified"`
	Name          string    `gorm:"column:name"`
	AvatarURL     string    `gorm:"column:avatar_url"`
	Status        string    `gorm:"column:status"` // statusActive / statusBanned
	CreatedAt     time.Time `gorm:"column:created_at;autoCreateTime"`
	UpdatedAt     time.Time `gorm:"column:updated_at;autoUpdateTime"`
}

func (userRow) TableName() string { return "users" }

// users.status 的取值。只有 statusActive 的账号能用; 别的值 (含将来加的) 一律不能用。
const (
	statusActive = "active"
	statusBanned = "banned"
)

// toUser 行 → 库看到的用户: 状态映射成"现在能不能用"。
func (r *userRow) toUser() *account.User {
	return &account.User{
		ID:            r.ID,
		InternalID:    r.InternalID,
		Username:      r.Username,
		Email:         r.Email,
		EmailVerified: r.EmailVerified,
		Name:          r.Name,
		AvatarURL:     r.AvatarURL,
		Enabled:       r.Status == statusActive,
	}
}

// userRowFrom 库的用户 → 要写入的行 (建号时用): 能用的写 statusActive。时间戳由 GORM 填。
func userRowFrom(u *account.User) userRow {
	status := statusBanned
	if u.Enabled {
		status = statusActive
	}
	return userRow{
		ID:            u.ID,
		InternalID:    u.InternalID,
		Username:      u.Username,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		Name:          u.Name,
		AvatarURL:     u.AvatarURL,
		Status:        status,
	}
}

// federatedIdentityRow federated_identities 表; 字段与 account.FederatedIdentity 相同。
type federatedIdentityRow struct {
	ID        int64     `gorm:"column:id;primaryKey"`
	UserID    int64     `gorm:"column:user_id"`
	Provider  string    `gorm:"column:provider"`
	Subject   string    `gorm:"column:subject"`
	Email     string    `gorm:"column:email"` // 审计用, 空串 Omit 落 NULL
	CreatedAt time.Time `gorm:"column:created_at;autoCreateTime"`
}

func (federatedIdentityRow) TableName() string { return "federated_identities" }

// authCodeRow auth_codes 表; 字段与 op.AuthCode 相同。
type authCodeRow struct {
	ID            int64      `gorm:"column:id;primaryKey"`
	CodeHash      string     `gorm:"column:code_hash"`
	ClientID      string     `gorm:"column:client_id"`
	UserID        int64      `gorm:"column:user_id"`
	RedirectURI   string     `gorm:"column:redirect_uri"`
	Scope         string     `gorm:"column:scope"`
	Nonce         string     `gorm:"column:nonce"`
	PKCEChallenge string     `gorm:"column:pkce_challenge"`
	ExpiresAt     time.Time  `gorm:"column:expires_at"`
	Consumed      bool       `gorm:"column:consumed"`
	AuthTime      *time.Time `gorm:"column:auth_time"`
	// Resource 加列之前、以及旧版本程序写的行是 NULL, 读出来是空串
	Resource string `gorm:"column:resource"`
}

func (authCodeRow) TableName() string { return "auth_codes" }

// refreshTokenRow refresh_tokens 表; 字段与 op.RefreshToken 相同。
type refreshTokenRow struct {
	ID              int64      `gorm:"column:id;primaryKey"`
	TokenHash       string     `gorm:"column:token_hash"`
	FamilyID        string     `gorm:"column:family_id"`
	UserID          int64      `gorm:"column:user_id"`
	ClientID        string     `gorm:"column:client_id"`
	Scope           string     `gorm:"column:scope"`
	ExpiresAt       time.Time  `gorm:"column:expires_at"`
	Revoked         bool       `gorm:"column:revoked"`
	AuthTime        *time.Time `gorm:"column:auth_time"`
	FamilyStartedAt *time.Time `gorm:"column:family_started_at"`
	Resource        string     `gorm:"column:resource"`
}

func (refreshTokenRow) TableName() string { return "refresh_tokens" }

// pairwiseSubRow pairwise_subs 表 —— sub 的反查映射。
type pairwiseSubRow struct {
	ID       int64  `gorm:"column:id;primaryKey"`
	ClientID string `gorm:"column:client_id"`
	Sub      string `gorm:"column:sub"`
	UserID   int64  `gorm:"column:user_id"`
}

func (pairwiseSubRow) TableName() string { return "pairwise_subs" }

// consentRow consents 表; 字段与 consent.Record 相同。
type consentRow struct {
	ID        int64      `gorm:"column:id;primaryKey"`
	UserID    int64      `gorm:"column:user_id"`
	ClientID  string     `gorm:"column:client_id"`
	Resource  string     `gorm:"column:resource"`
	Scope     string     `gorm:"column:scope"`
	CreatedAt time.Time  `gorm:"column:created_at"`
	RevokedAt *time.Time `gorm:"column:revoked_at"`
}

func (consentRow) TableName() string { return "consents" }

// 编译期确认: 字段相同的行类型能与库的类型互转 (库里加了字段、这里没跟上时编译不过)。
var (
	_ = op.AuthCode(authCodeRow{})
	_ = authCodeRow(op.AuthCode{})
	_ = op.RefreshToken(refreshTokenRow{})
	_ = refreshTokenRow(op.RefreshToken{})
	_ = account.FederatedIdentity(federatedIdentityRow{})
	_ = federatedIdentityRow(account.FederatedIdentity{})
	_ = consent.Record(consentRow{})
	_ = consentRow(consent.Record{})
)
