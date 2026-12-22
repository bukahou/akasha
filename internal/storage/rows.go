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
// 两边不同的只有两处: 用户编号 (库里是不透明的字符串, 表里是 BIGINT, 见 userid.go) 与
// 用户的状态 (库里只有"能不能用")。转换函数逐个字段写明; rows_test.go 用填满每个字段的
// 值来回转换一趟, 库或表里加了字段而这里没跟上时测试会红。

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
		ID:            userIDOf(r.ID),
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
// 还没有编号的 (新建) ID 留 0, 由数据库分配; 有编号却不是本服务的格式时返回 errInvalidUserID。
func userRowFrom(u *account.User) (userRow, error) {
	var id int64
	if u.ID != "" {
		n, ok := rowUserID(u.ID)
		if !ok {
			return userRow{}, errInvalidUserID
		}
		id = n
	}
	status := statusBanned
	if u.Enabled {
		status = statusActive
	}
	return userRow{
		ID:            id,
		InternalID:    u.InternalID,
		Username:      u.Username,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		Name:          u.Name,
		AvatarURL:     u.AvatarURL,
		Status:        status,
	}, nil
}

// federatedIdentityRow federated_identities 表。
type federatedIdentityRow struct {
	ID        int64     `gorm:"column:id;primaryKey"`
	UserID    int64     `gorm:"column:user_id"`
	Provider  string    `gorm:"column:provider"`
	Subject   string    `gorm:"column:subject"`
	Email     string    `gorm:"column:email"` // 审计用, 空串 Omit 落 NULL
	CreatedAt time.Time `gorm:"column:created_at;autoCreateTime"`
}

func (federatedIdentityRow) TableName() string { return "federated_identities" }

// authCodeRow auth_codes 表。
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

// refreshTokenRow refresh_tokens 表。
type refreshTokenRow struct {
	ID              int64      `gorm:"column:id;primaryKey"`
	TokenHash       string     `gorm:"column:token_hash"`
	FamilyID        string     `gorm:"column:family_id"`
	UserID          int64      `gorm:"column:user_id"`
	ClientID        string     `gorm:"column:client_id"`
	Scope           string     `gorm:"column:scope"`
	ExpiresAt       time.Time  `gorm:"column:expires_at"`
	Revoked         bool       `gorm:"column:revoked"`
	ReplacedAt      *time.Time `gorm:"column:replaced_at"`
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

// consentRow consents 表。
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

// ---- 互转 ----
//
// 库 → 行的方向会把用户编号换成表内主键: 编号不是本服务签出的格式 (见 rowUserID) 时返回
// errInvalidUserID, 什么都不写。行 → 库的方向总能成功。

func identityRowFrom(fi *account.FederatedIdentity) (federatedIdentityRow, error) {
	uid, ok := rowUserID(fi.UserID)
	if !ok {
		return federatedIdentityRow{}, errInvalidUserID
	}
	return federatedIdentityRow{
		ID: fi.ID, UserID: uid, Provider: fi.Provider, Subject: fi.Subject, Email: fi.Email, CreatedAt: fi.CreatedAt,
	}, nil
}

func (r *federatedIdentityRow) toIdentity() *account.FederatedIdentity {
	return &account.FederatedIdentity{
		ID: r.ID, UserID: userIDOf(r.UserID), Provider: r.Provider, Subject: r.Subject, Email: r.Email, CreatedAt: r.CreatedAt,
	}
}

func authCodeRowFrom(ac *op.AuthCode) (authCodeRow, error) {
	uid, ok := rowUserID(ac.UserID)
	if !ok {
		return authCodeRow{}, errInvalidUserID
	}
	return authCodeRow{
		ID: ac.ID, CodeHash: ac.CodeHash, ClientID: ac.ClientID, UserID: uid, RedirectURI: ac.RedirectURI,
		Scope: ac.Scope, Nonce: ac.Nonce, PKCEChallenge: ac.PKCEChallenge, ExpiresAt: ac.ExpiresAt,
		Consumed: ac.Consumed, AuthTime: ac.AuthTime, Resource: ac.Resource,
	}, nil
}

func (r *authCodeRow) toAuthCode() *op.AuthCode {
	return &op.AuthCode{
		ID: r.ID, CodeHash: r.CodeHash, ClientID: r.ClientID, UserID: userIDOf(r.UserID), RedirectURI: r.RedirectURI,
		Scope: r.Scope, Nonce: r.Nonce, PKCEChallenge: r.PKCEChallenge, ExpiresAt: r.ExpiresAt,
		Consumed: r.Consumed, AuthTime: r.AuthTime, Resource: r.Resource,
	}
}

func refreshTokenRowFrom(rt *op.RefreshToken) (refreshTokenRow, error) {
	uid, ok := rowUserID(rt.UserID)
	if !ok {
		return refreshTokenRow{}, errInvalidUserID
	}
	return refreshTokenRow{
		ID: rt.ID, TokenHash: rt.TokenHash, FamilyID: rt.FamilyID, UserID: uid, ClientID: rt.ClientID,
		Scope: rt.Scope, ExpiresAt: rt.ExpiresAt, Revoked: rt.Revoked, ReplacedAt: rt.ReplacedAt, AuthTime: rt.AuthTime,
		FamilyStartedAt: rt.FamilyStartedAt, Resource: rt.Resource,
	}, nil
}

func (r *refreshTokenRow) toRefreshToken() *op.RefreshToken {
	return &op.RefreshToken{
		ID: r.ID, TokenHash: r.TokenHash, FamilyID: r.FamilyID, UserID: userIDOf(r.UserID), ClientID: r.ClientID,
		Scope: r.Scope, ExpiresAt: r.ExpiresAt, Revoked: r.Revoked, ReplacedAt: r.ReplacedAt, AuthTime: r.AuthTime,
		FamilyStartedAt: r.FamilyStartedAt, Resource: r.Resource,
	}
}

func consentRowFrom(rec *consent.Record) (consentRow, error) {
	uid, ok := rowUserID(rec.UserID)
	if !ok {
		return consentRow{}, errInvalidUserID
	}
	return consentRow{
		ID: rec.ID, UserID: uid, ClientID: rec.ClientID, Resource: rec.Resource, Scope: rec.Scope,
		CreatedAt: rec.CreatedAt, RevokedAt: rec.RevokedAt,
	}, nil
}

func (r *consentRow) toRecord() consent.Record {
	return consent.Record{
		ID: r.ID, UserID: userIDOf(r.UserID), ClientID: r.ClientID, Resource: r.Resource, Scope: r.Scope,
		CreatedAt: r.CreatedAt, RevokedAt: r.RevokedAt,
	}
}
