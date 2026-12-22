package signinapp

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"

	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// LocalUsers 交给本地注册入口的适配层: 读用户 (UserReader)、按标识找人与改标识 (IdentifierStore、UnverifiedEmailFinder)、
// 建号 (LocalUserCreator)、注销时停用与删除 (account.Eraser)。每条语句都带 kind = 'local': 第三方账号对本地注册入口不存在。
type LocalUsers struct{ t *UserTable }

var (
	_ localaccount.UserReader            = (*LocalUsers)(nil)
	_ localaccount.IdentifierStore       = (*LocalUsers)(nil)
	_ localaccount.UnverifiedEmailFinder = (*LocalUsers)(nil)
	_ localaccount.LocalUserCreator      = (*LocalUsers)(nil)
	_ account.Eraser                     = (*LocalUsers)(nil)
)

// GetLocalUser 本地账号; 没有这个本地账号 (包括编号属于第三方账号) 时返回 nil 与 nil。
func (l *LocalUsers) GetLocalUser(ctx context.Context, id account.UserID) (*account.User, error) {
	var (
		user     account.User
		verified int64
		state    string
	)
	err := l.t.db.QueryRowContext(ctx, `SELECT username, COALESCE(email, ''), email_verified, display_name, avatar_url, state
		FROM app_users WHERE id = ? AND kind = 'local'`, string(id)).
		Scan(&user.Username, &user.Email, &verified, &user.Name, &user.AvatarURL, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("signinapp: 读本地账号: %w", err)
	}
	user.ID, user.EmailVerified, user.Enabled = id, verified != 0, state == stateActive
	return &user, nil
}

// FindByIdentifier 按用户名或【验证过的】邮箱找本地账号。同一个邮箱另有一个第三方账号时, 找到的是本地那个
// (第三方账号不在查找范围里)。交回的 Value 是表里存着的那一个, 不是查询的写法。
func (l *LocalUsers) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	var query string
	switch id.Kind {
	case localaccount.IdentifierUsername:
		query = `SELECT id, username FROM app_users WHERE kind = 'local' AND username = ?`
	case localaccount.IdentifierEmail:
		query = `SELECT id, email FROM app_users WHERE kind = 'local' AND email = ? AND email_verified = 1`
	default:
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	var userID, stored string
	err := l.t.db.QueryRowContext(ctx, query, id.Value).Scan(&userID, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	if err != nil {
		return "", localaccount.IdentifierInfo{}, false, fmt.Errorf("signinapp: 按标识找本地账号: %w", err)
	}
	return account.UserID(userID), localaccount.IdentifierInfo{Kind: id.Kind, Value: stored, Verified: true}, true, nil
}

// FindUsersByUnverifiedEmail 按邮箱找本地账号, 没验证过的也算: 只给「凭发到这个地址的邀请设口令」用 (库只认恰好一个)。
func (l *LocalUsers) FindUsersByUnverifiedEmail(ctx context.Context, email string) ([]account.UserID, error) {
	rows, err := l.t.db.QueryContext(ctx, `SELECT id FROM app_users WHERE kind = 'local' AND email = ? LIMIT 2`, email)
	if err != nil {
		return nil, fmt.Errorf("signinapp: 按邮箱找本地账号: %w", err)
	}
	defer rows.Close()
	var out []account.UserID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("signinapp: 按邮箱找本地账号: %w", err)
		}
		out = append(out, account.UserID(id))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("signinapp: 按邮箱找本地账号: %w", err)
	}
	return out, nil
}

// ListIdentifiers 本地账号的用户名与邮箱 (至多两条); 不是本地账号时为空。
func (l *LocalUsers) ListIdentifiers(ctx context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	user, err := l.GetLocalUser(ctx, id)
	if err != nil || user == nil {
		return nil, err
	}
	out := []localaccount.IdentifierInfo{{Kind: localaccount.IdentifierUsername, Value: user.Username, Verified: true}}
	if user.Email != "" {
		out = append(out, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: user.Email, Verified: user.EmailVerified})
	}
	return out, nil
}

// SaveIdentifier 改本地账号的用户名或邮箱。撞唯一约束时报成库认得的码。
func (l *LocalUsers) SaveIdentifier(ctx context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	var (
		res sql.Result
		err error
	)
	switch info.Kind {
	case localaccount.IdentifierUsername:
		res, err = l.t.db.ExecContext(ctx, `UPDATE app_users SET username = ? WHERE id = ? AND kind = 'local'`, info.Value, string(id))
	case localaccount.IdentifierEmail:
		res, err = l.t.db.ExecContext(ctx, `UPDATE app_users SET email = ?, email_verified = ? WHERE id = ? AND kind = 'local'`,
			nullable(info.Value), boolInt(info.Verified), string(id))
	default:
		return fmt.Errorf("signinapp: 不支持的标识种类 %q", info.Kind)
	}
	if sqlitedb.IsUniqueViolation(err) {
		if info.Kind == localaccount.IdentifierUsername {
			return localaccount.NewError(localaccount.CodeUsernameTaken, "用户名已被占用")
		}
		return localaccount.NewError(localaccount.CodeEmailTaken, "邮箱已被占用")
	}
	if err != nil {
		return fmt.Errorf("signinapp: 改标识: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("signinapp: 改标识: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("signinapp: 改标识: %w", ErrNoSuchUser)
	}
	return nil
}

// CreateLocalUser 建本地账号。撞唯一约束时按「用户名是否已被本地账号占用」分成 username_taken 与 email_taken
// (查一次表, 不解析错误文字)。
func (l *LocalUsers) CreateLocalUser(ctx context.Context, nu localaccount.NewLocalUser) (account.UserID, error) {
	id := rand.Text()
	_, err := l.t.db.ExecContext(ctx, `INSERT INTO app_users (id, kind, username, email, email_verified, display_name, state, created_at)
		VALUES (?, 'local', ?, ?, ?, ?, ?, ?)`,
		id, nu.Username, nullable(nu.Email), boolInt(nu.EmailVerified), nu.Name, stateActive, l.t.now().Unix())
	if sqlitedb.IsUniqueViolation(err) {
		var taken int
		if qerr := l.t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_users WHERE kind = 'local' AND username = ?`, nu.Username).Scan(&taken); qerr != nil {
			return "", fmt.Errorf("signinapp: 建号撞了唯一约束, 再查是哪一个也失败: %w", errors.Join(err, qerr))
		}
		if taken > 0 {
			return "", localaccount.NewError(localaccount.CodeUsernameTaken, "用户名已被占用")
		}
		return "", localaccount.NewError(localaccount.CodeEmailTaken, "邮箱已被占用")
	}
	if err != nil {
		return "", fmt.Errorf("signinapp: 建本地账号: %w", err)
	}
	return account.UserID(id), nil
}

// MarkDeleting 注销的第一步: 标成「正在注销」(之后 Enabled 恒为 false)。编号属于第三方账号 → ErrWrongAccountKind,
// 什么都不动 (注销就停在这一步); 账号已不存在 → 什么都不做 (幂等)。
func (l *LocalUsers) MarkDeleting(ctx context.Context, id account.UserID) error {
	return l.t.markDeleting(ctx, id, KindLocal)
}

// DeleteUser 注销的删用户那一步: 只删本地账号的行 (本地账号没有上游身份)。幂等。
func (l *LocalUsers) DeleteUser(ctx context.Context, id account.UserID) error {
	if _, err := l.t.db.ExecContext(ctx, `DELETE FROM app_users WHERE id = ? AND kind = 'local'`, string(id)); err != nil {
		return fmt.Errorf("signinapp: 删本地账号: %w", err)
	}
	return nil
}
