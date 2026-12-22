package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// Accounts account.Store 的 database/sql 实现: 用户与上游身份关联 (表见 Dialect.AccountsSchema)。
//
// 给没有自己用户表的应用。用户编号是随机 UUID (v4) 的字符串; 没有用户名的账号 (账号策略的 Username
// 返回空串) 存 NULL。注销用的 account.Eraser 也在它上面 (见 erasure.go)。已有用户表的应用自己实现 account.Store, 不用它。
type Accounts struct {
	db *sql.DB
	d  Dialect
}

var _ account.Store = (*Accounts)(nil)

// NewAccounts db 是应用打开的连接 (表已由应用的迁移建好)。
func NewAccounts(db *sql.DB, d Dialect) (*Accounts, error) {
	if db == nil {
		return nil, errNoDB
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return &Accounts{db: db, d: d}, nil
}

func (a *Accounts) GetIdentity(ctx context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	var (
		fi      account.FederatedIdentity
		userID  string
		created int64
	)
	err := a.db.QueryRowContext(ctx, a.d.bind(`SELECT id, user_id, provider, subject, COALESCE(email, ''), created_at
		FROM idp_identities WHERE provider = ? AND subject = ?`), provider, subject).
		Scan(&fi.ID, &userID, &fi.Provider, &fi.Subject, &fi.Email, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取上游身份关联: %w", err)
	}
	fi.UserID, fi.CreatedAt = account.UserID(userID), timeOf(created)
	return &fi, nil
}

func (a *Accounts) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	var (
		u                      account.User
		userID                 string
		emailVerified, enabled int64
	)
	err := a.db.QueryRowContext(ctx, a.d.bind(`SELECT id, internal_id, COALESCE(username, ''), COALESCE(email, ''),
		email_verified, name, avatar_url, enabled FROM idp_users WHERE id = ?`), string(id)).
		Scan(&userID, &u.InternalID, &u.Username, &u.Email, &emailVerified, &u.Name, &u.AvatarURL, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sqlstore: 取用户: %w", err)
	}
	u.ID, u.EmailVerified, u.Enabled = account.UserID(userID), emailVerified != 0, enabled != 0
	return &u, nil
}

// ExistsUsername 空串不算占用 (没有用户名的账号存 NULL)。
func (a *Accounts) ExistsUsername(ctx context.Context, username string) (bool, error) {
	if username == "" {
		return false, nil
	}
	var one int
	err := a.db.QueryRowContext(ctx, a.d.bind(`SELECT 1 FROM idp_users WHERE username = ? LIMIT 1`), username).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("sqlstore: 查用户名: %w", err)
	}
	return true, nil
}

// CreateUserWithIdentity 用户与关联在一个事务里建; 撞唯一约束 (同一上游身份、同一用户名、同一稳定键) 时两行都不留。
// 稳定键已属于别的用户时返回的错误包着 account.ErrInternalIDTaken。编号在提交之后才写回 u 与 fi。
func (a *Accounts) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	if err := a.createInTx(ctx, u, fi); err != nil {
		// 事务已经结束 (SQLite 的写锁已放掉), 重查在事务之外
		return a.classifyCreateError(ctx, u.InternalID, err)
	}
	return nil
}

// createInTx CreateUserWithIdentity 的事务本身。
func (a *Accounts) createInTx(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	id := newUUID()
	now := time.Now()
	sec := unixFloor(now)
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlstore: 建号: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	// 第一条就是写: SQLite 在事务开头拿写锁时会按 busy_timeout 排队 (先读后写的事务拿不到这个保证)
	if _, err := tx.ExecContext(ctx, a.d.bind(`INSERT INTO idp_users
		(id, internal_id, username, email, email_verified, name, avatar_url, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		id, u.InternalID, nullableString(u.Username), nullableString(u.Email), boolInt(u.EmailVerified), u.Name, u.AvatarURL,
		boolInt(u.Enabled), sec, sec); err != nil {
		return fmt.Errorf("sqlstore: 建用户: %w", err)
	}
	identityID, err := a.d.insertID(ctx, tx, `INSERT INTO idp_identities (user_id, provider, subject, email, created_at)
		VALUES (?, ?, ?, ?, ?)`, id, fi.Provider, fi.Subject, nullableString(fi.Email), sec)
	if err != nil {
		return fmt.Errorf("sqlstore: 建上游身份关联: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlstore: 建号: %w", err)
	}
	u.ID = account.UserID(id)
	fi.ID, fi.UserID, fi.CreatedAt = identityID, u.ID, timeOf(sec)
	return nil
}

// classifyCreateError 建用户失败之后重查一次稳定键 (不按驱动的错误码猜撞了哪个约束): 已属于别的用户 →
// 包上 account.ErrInternalIDTaken (Service 据此改用随机值再建); 否则原样。
func (a *Accounts) classifyCreateError(ctx context.Context, internalID string, err error) error {
	var one int
	switch qerr := a.db.QueryRowContext(ctx, a.d.bind(`SELECT 1 FROM idp_users WHERE internal_id = ?`), internalID).Scan(&one); {
	case qerr == nil:
		return fmt.Errorf("%w: %w", account.ErrInternalIDTaken, err)
	case errors.Is(qerr, sql.ErrNoRows):
		return err
	default:
		return fmt.Errorf("%w (重查稳定键也失败了: %w)", err, qerr)
	}
}

// UpdateProfile 用户名与能否使用不动。
func (a *Accounts) UpdateProfile(ctx context.Context, userID account.UserID, p account.Profile) error {
	if _, err := a.db.ExecContext(ctx, a.d.bind(`UPDATE idp_users SET email = ?, email_verified = ?, name = ?, avatar_url = ?,
		updated_at = ? WHERE id = ?`),
		nullableString(p.Email), boolInt(p.EmailVerified), p.Name, p.AvatarURL, unixFloor(time.Now()), string(userID)); err != nil {
		return fmt.Errorf("sqlstore: 改资料: %w", err)
	}
	return nil
}

// SetEnabled 启用或停用一个账号 (应用的管理功能用; 不在 account.Store 里)。账号不存在时返回 ErrNoSuchUser。
// 注销没做完的账号也是停用状态, 不要用它重新启用 (见 MarkDeleting)。
// 停用之后, 库下一次读这个账号 (登录、续跑、换令牌、/userinfo) 就拒绝它。
//
// 受影响 0 行不等于没有这个账号: MySQL / TiDB 默认按「实际改变的行数」回报, 账号本来就是这个状态、更新时刻又落在
// 同一秒时一列都没变。0 行时再查一次这个编号在不在。
func (a *Accounts) SetEnabled(ctx context.Context, userID account.UserID, enabled bool) error {
	res, err := a.db.ExecContext(ctx, a.d.bind(`UPDATE idp_users SET enabled = ?, updated_at = ? WHERE id = ?`),
		boolInt(enabled), unixFloor(time.Now()), string(userID))
	if err != nil {
		return fmt.Errorf("sqlstore: 改账号状态: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlstore: 改账号状态: %w", err)
	}
	if n > 0 {
		return nil
	}
	var one int
	err = a.db.QueryRowContext(ctx, a.d.bind(`SELECT 1 FROM idp_users WHERE id = ?`), string(userID)).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNoSuchUser
	case err != nil:
		return fmt.Errorf("sqlstore: 改账号状态: %w", err)
	}
	return nil
}

// ErrNoSuchUser 没有这个用户编号的账号。
var ErrNoSuchUser = errors.New("sqlstore: 没有这个账号")

// nullableString 空串存 NULL (用户名、邮箱: 空 = 没有)。
func nullableString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

// newUUID 随机 UUID (RFC 9562 v4) 的字符串形式。
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read 不会失败 (Go 1.24 起失败即进程崩溃)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
