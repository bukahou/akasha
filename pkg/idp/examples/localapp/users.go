package localapp

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"

	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// Users 应用自己的用户表 (app_users) 上的几个小接口: 本地账号模块按开的功能要它们 —— 读用户 (UserReader)、
// 按标识找人与改标识 (IdentifierStore 与可选的 UnverifiedEmailFinder)、建号 (LocalUserCreator)、
// 注销时停用与删除 (account.Eraser)。角色、状态、业务字段都在应用里, 库只看 account.User 的几个字段。
type Users struct {
	db  *sql.DB
	now func() time.Time
}

var (
	_ localaccount.UserReader            = (*Users)(nil)
	_ localaccount.IdentifierStore       = (*Users)(nil)
	_ localaccount.UnverifiedEmailFinder = (*Users)(nil)
	_ localaccount.LocalUserCreator      = (*Users)(nil)
	_ account.Eraser                     = (*Users)(nil)
)

// 用户的状态与角色。
const (
	stateActive    = "active"
	stateSuspended = "suspended"
	stateDeleting  = "deleting"

	RoleMember = "member"
	RoleAdmin  = "admin"
)

// NewUsers db 已执行过 Migrations。
func NewUsers(db *sql.DB, now func() time.Time) *Users { return &Users{db: db, now: now} }

// GetLocalUser 没有这个用户时返回 nil 与 nil (这张表里只有本地账号)。只有 active 的能登录 (停用的、正在注销的 Enabled 为 false)。
func (u *Users) GetLocalUser(ctx context.Context, id account.UserID) (*account.User, error) {
	var (
		user     account.User
		verified int64
		state    string
	)
	err := u.db.QueryRowContext(ctx, `SELECT username, COALESCE(email, ''), email_verified, display_name, state
		FROM app_users WHERE id = ?`, string(id)).Scan(&user.Username, &user.Email, &verified, &user.Name, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("localapp: 读用户: %w", err)
	}
	user.ID, user.EmailVerified, user.Enabled = id, verified != 0, state == stateActive
	return &user, nil
}

// FindByIdentifier 按用户名或【验证过的】邮箱找人 (没验证过的邮箱不拿来找人: 否则找回、邮箱登录会落到一个
// 没证明过拿得到这个地址的账号上)。交回的 Value 是表里存着的那一个, 不是查询的写法: 换成按忽略大小写的规则比较的库时,
// 两者会不同。
func (u *Users) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	var query string
	switch id.Kind {
	case localaccount.IdentifierUsername:
		query = `SELECT id, username FROM app_users WHERE username = ?`
	case localaccount.IdentifierEmail:
		query = `SELECT id, email FROM app_users WHERE email = ? AND email_verified = 1`
	default:
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	var userID, stored string
	err := u.db.QueryRowContext(ctx, query, id.Value).Scan(&userID, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	if err != nil {
		return "", localaccount.IdentifierInfo{}, false, fmt.Errorf("localapp: 按标识找人: %w", err)
	}
	return account.UserID(userID), localaccount.IdentifierInfo{Kind: id.Kind, Value: stored, Verified: true}, true, nil
}

// FindUsersByUnverifiedEmail 按邮箱找人, 没验证过的也算: 只给「凭发到这个地址的邀请设口令」用 (库只认恰好一个)。
func (u *Users) FindUsersByUnverifiedEmail(ctx context.Context, email string) ([]account.UserID, error) {
	rows, err := u.db.QueryContext(ctx, `SELECT id FROM app_users WHERE email = ? LIMIT 2`, email)
	if err != nil {
		return nil, fmt.Errorf("localapp: 按邮箱找人: %w", err)
	}
	defer rows.Close()
	var out []account.UserID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("localapp: 按邮箱找人: %w", err)
		}
		out = append(out, account.UserID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("localapp: 按邮箱找人: %w", err)
	}
	return out, nil
}

// ListIdentifiers 表里只有一个用户名列、一个邮箱列: 返回至多两条。
func (u *Users) ListIdentifiers(ctx context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	user, err := u.GetLocalUser(ctx, id)
	if err != nil || user == nil {
		return nil, err
	}
	out := []localaccount.IdentifierInfo{{Kind: localaccount.IdentifierUsername, Value: user.Username, Verified: true}}
	if user.Email != "" {
		out = append(out, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: user.Email, Verified: user.EmailVerified})
	}
	return out, nil
}

// SaveIdentifier 改用户名或邮箱 (改邮箱、标记已验证)。撞唯一约束时报成库认得的码。
func (u *Users) SaveIdentifier(ctx context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	var (
		res sql.Result
		err error
	)
	switch info.Kind {
	case localaccount.IdentifierUsername:
		res, err = u.db.ExecContext(ctx, `UPDATE app_users SET username = ? WHERE id = ?`, info.Value, string(id))
	case localaccount.IdentifierEmail:
		res, err = u.db.ExecContext(ctx, `UPDATE app_users SET email = ?, email_verified = ? WHERE id = ?`,
			nullable(info.Value), boolInt(info.Verified), string(id))
	default:
		return fmt.Errorf("localapp: 不支持的标识种类 %q", info.Kind)
	}
	if sqlitedb.IsUniqueViolation(err) {
		if info.Kind == localaccount.IdentifierUsername {
			return localaccount.NewError(localaccount.CodeUsernameTaken, "用户名已被占用")
		}
		return localaccount.NewError(localaccount.CodeEmailTaken, "邮箱已被占用")
	}
	if err != nil {
		return fmt.Errorf("localapp: 改标识: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("localapp: 改标识: 用户 %s 不存在或改不了 (%v)", id, err)
	}
	return nil
}

// appData 建号时交给 CreateLocalUser 的应用数据 (库原样转交, 不读)。
type appData struct {
	Role string
}

// CreateLocalUser 建号。撞唯一约束时按「用户名是否已被占用」分成 username_taken 与 email_taken
// (查一次表, 不解析错误文字)。
func (u *Users) CreateLocalUser(ctx context.Context, nu localaccount.NewLocalUser) (account.UserID, error) {
	role := RoleMember
	if d, ok := nu.AppData.(appData); ok && d.Role != "" {
		role = d.Role
	}
	id := rand.Text()
	_, err := u.db.ExecContext(ctx, `INSERT INTO app_users (id, username, email, email_verified, display_name, role, state, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, nu.Username, nullable(nu.Email), boolInt(nu.EmailVerified), nu.Name, role, stateActive, u.now().Unix())
	if sqlitedb.IsUniqueViolation(err) {
		var taken int
		if qerr := u.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_users WHERE username = ?`, nu.Username).Scan(&taken); qerr != nil {
			return "", fmt.Errorf("localapp: 建号撞了唯一约束, 再查是哪一个也失败: %w", errors.Join(err, qerr))
		}
		if taken > 0 {
			return "", localaccount.NewError(localaccount.CodeUsernameTaken, "用户名已被占用")
		}
		return "", localaccount.NewError(localaccount.CodeEmailTaken, "邮箱已被占用")
	}
	if err != nil {
		return "", fmt.Errorf("localapp: 建号: %w", err)
	}
	return account.UserID(id), nil
}

// MarkDeleting 注销的第一步: 标成「正在注销」(之后 Enabled 恒为 false)。幂等; 用户已不存在不是错误。
func (u *Users) MarkDeleting(ctx context.Context, id account.UserID) error {
	if _, err := u.db.ExecContext(ctx, `UPDATE app_users SET state = ? WHERE id = ?`, stateDeleting, string(id)); err != nil {
		return fmt.Errorf("localapp: 停用: %w", err)
	}
	return nil
}

// DeleteUser 注销的最后一步: 删用户行 (这个应用没有上游身份关联表)。幂等。
func (u *Users) DeleteUser(ctx context.Context, id account.UserID) error {
	if _, err := u.db.ExecContext(ctx, `DELETE FROM app_users WHERE id = ?`, string(id)); err != nil {
		return fmt.Errorf("localapp: 删用户: %w", err)
	}
	return nil
}

// Role 用户的角色 (管理面的权限检查用); 没有这个用户时返回空串。
func (u *Users) Role(ctx context.Context, id account.UserID) (string, error) {
	var role string
	err := u.db.QueryRowContext(ctx, `SELECT role FROM app_users WHERE id = ? AND state = ?`, string(id), stateActive).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("localapp: 读角色: %w", err)
	}
	return role, nil
}

// CountAdmins 还能用的管理员有几个 (「至少留一个管理员」用)。
func (u *Users) CountAdmins(ctx context.Context) (int, error) {
	var n int
	if err := u.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_users WHERE role = ? AND state = ?`, RoleAdmin, stateActive).Scan(&n); err != nil {
		return 0, fmt.Errorf("localapp: 数管理员: %w", err)
	}
	return n, nil
}

// ErrLastAdmin 这一步会让应用没有能用的管理员。
var ErrLastAdmin = errors.New("localapp: 至少要留一个管理员")

// keepAnAdmin 带条件的 UPDATE 里的那一段: 要改的不是管理员, 或还有别的能用的管理员。判断与改写在同一条语句里
// (SQLite 执行一条语句时拿着写锁): 两个管理员同时封、删对方时, 后执行的那一条看到的已是只剩一个。
// 先数、再改的写法 (两步) 在这里会让两个都过。
const keepAnAdmin = `(role <> ? OR (SELECT COUNT(*) FROM app_users WHERE role = ? AND state = ?) > 1)`

// SuspendKeepingAnAdmin 管理员停用一个用户 (应用自己的状态; 之后调 Admin.RevokeSessions 踢掉会话)。
// 会让应用没有能用的管理员时不改、返回 ErrLastAdmin; 用户已不是能用的状态或不存在时什么都不做。
func (u *Users) SuspendKeepingAnAdmin(ctx context.Context, id account.UserID) error {
	return u.leaveActive(ctx, id, stateSuspended)
}

// MarkDeletingKeepingAnAdmin 注销编排的 DeleteHooks.Before 用: 同上, 标成「正在注销」(编排随后的 MarkDeleting 幂等)。
// 返回 ErrLastAdmin 即否决, 什么都没动。
func (u *Users) MarkDeletingKeepingAnAdmin(ctx context.Context, id account.UserID) error {
	return u.leaveActive(ctx, id, stateDeleting)
}

func (u *Users) leaveActive(ctx context.Context, id account.UserID, to string) error {
	res, err := u.db.ExecContext(ctx, `UPDATE app_users SET state = ? WHERE id = ? AND state = ? AND `+keepAnAdmin,
		to, string(id), stateActive, RoleAdmin, RoleAdmin, stateActive)
	if err != nil {
		return fmt.Errorf("localapp: 改用户状态: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("localapp: 改用户状态: %w", err)
	}
	if n > 0 {
		return nil
	}
	// 没改: 不是能用的状态 (或不存在), 或是最后一个能用的管理员
	role, err := u.Role(ctx, id)
	if err != nil {
		return err
	}
	if role == RoleAdmin {
		return ErrLastAdmin
	}
	return nil
}

func nullable(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
