package embedapp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"

	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 成员表上的本地账号接口 (用法 ③: 本地账号模块与身份内核共用这一张表): 按邮箱找人、建本地成员、上游身份关联的
// 列出 / 加 / 删 (绑定、解绑)、注销时的停用与删除。口令、计数、吊销纪元在库的 localaccount/sqlstore 表里。

var (
	_ localaccount.IdentifierStore  = (*Members)(nil)
	_ localaccount.LocalUserCreator = (*Members)(nil)
	_ account.IdentityLinker        = (*Members)(nil)
	_ account.Eraser                = (*Members)(nil)
)

// FindByIdentifier 只认本应用验证过 (email_verified_locally)、且只属于一个成员的邮箱 (这个应用没有用户名; 邮箱列不唯一:
// 经两个上游建的两个成员可以同一个邮箱)。上游说的「已验证」不算: 否则找回口令会发到上游声称的地址, 经上游另建的成员带着
// 同一个地址也会让这里「不唯一」、挤掉原来的口令成员。
func (m *Members) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	if id.Kind != localaccount.IdentifierEmail {
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	rows, err := m.db.QueryContext(ctx, `SELECT id FROM members WHERE email = ? AND email_verified_locally = 1 LIMIT 2`, id.Value)
	if err != nil {
		return "", localaccount.IdentifierInfo{}, false, fmt.Errorf("embedapp: 按邮箱找成员: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var memberID string
		if err := rows.Scan(&memberID); err != nil {
			return "", localaccount.IdentifierInfo{}, false, fmt.Errorf("embedapp: 按邮箱找成员: %w", err)
		}
		ids = append(ids, memberID)
	}
	if err := rows.Err(); err != nil {
		return "", localaccount.IdentifierInfo{}, false, fmt.Errorf("embedapp: 按邮箱找成员: %w", err)
	}
	if len(ids) != 1 {
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	return account.UserID(ids[0]), localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: id.Value, Verified: true}, true, nil
}

// ListIdentifiers 成员只有一个邮箱列; Verified 只看本应用验证过的那一列。没有这个成员时照样查一次, 返回空列表。
func (m *Members) ListIdentifiers(ctx context.Context, userID account.UserID) ([]localaccount.IdentifierInfo, error) {
	var (
		email        string
		verifiedHere int64
	)
	err := m.db.QueryRowContext(ctx, `SELECT COALESCE(email, ''), email_verified_locally FROM members WHERE id = ?`, string(userID)).
		Scan(&email, &verifiedHere)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("embedapp: 取成员的标识: %w", err)
	case email == "":
		return nil, nil
	}
	return []localaccount.IdentifierInfo{{Kind: localaccount.IdentifierEmail, Value: email, Verified: verifiedHere != 0}}, nil
}

// SaveIdentifier 改邮箱或标记已验证 (本地账号模块调): 只写本应用验证过的那一列。地址变了, 上游那一列清零 (它说的是原来那个地址)。
func (m *Members) SaveIdentifier(ctx context.Context, userID account.UserID, info localaccount.IdentifierInfo) error {
	if info.Kind != localaccount.IdentifierEmail {
		return fmt.Errorf("embedapp: 不支持的标识种类 %q", info.Kind)
	}
	res, err := m.db.ExecContext(ctx, `UPDATE members SET email = ?, email_verified_locally = ?,
		email_verified = CASE WHEN email IS ? THEN email_verified ELSE 0 END WHERE id = ?`,
		nullable(info.Value), boolInt(info.Verified), nullable(info.Value), string(userID))
	if err != nil {
		return fmt.Errorf("embedapp: 改邮箱: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("embedapp: 改邮箱: 成员不存在 (%v)", err)
	}
	return nil
}

// CreateLocalUser 建一个本地成员 (没有上游身份): 稳定键用库生成的随机值 (必须存, 算 sub 用); 「已验证」写本应用那一列。
func (m *Members) CreateLocalUser(ctx context.Context, nu localaccount.NewLocalUser) (account.UserID, error) {
	id := newMemberID()
	if _, err := m.db.ExecContext(ctx, `INSERT INTO members (id, stable_key, display_name, email, email_verified_locally, avatar_url, state, joined_at)
		VALUES (?, ?, ?, ?, ?, '', ?, ?)`, id, nu.InternalID, nu.Name, nullable(nu.Email), boolInt(nu.EmailVerified), StateActive,
		time.Now().Unix()); err != nil {
		return "", fmt.Errorf("embedapp: 建本地成员: %w", err)
	}
	return account.UserID(id), nil
}

// ListIdentities 成员的登录方式 (上游身份), 按建立的先后。
func (m *Members) ListIdentities(ctx context.Context, userID account.UserID) ([]account.FederatedIdentity, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT id, member_id, issuer, subject, COALESCE(email, ''), linked_at
		FROM member_logins WHERE member_id = ? ORDER BY id`, string(userID))
	if err != nil {
		return nil, fmt.Errorf("embedapp: 列出成员的登录方式: %w", err)
	}
	defer rows.Close()
	var out []account.FederatedIdentity
	for rows.Next() {
		var (
			fi       account.FederatedIdentity
			memberID string
			linked   int64
		)
		if err := rows.Scan(&fi.ID, &memberID, &fi.Provider, &fi.Subject, &fi.Email, &linked); err != nil {
			return nil, fmt.Errorf("embedapp: 列出成员的登录方式: %w", err)
		}
		fi.UserID, fi.CreatedAt = account.UserID(memberID), time.Unix(linked, 0).UTC()
		out = append(out, fi)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("embedapp: 列出成员的登录方式: %w", err)
	}
	return out, nil
}

// AddIdentity 已属于别的成员时返回 account.ErrIdentityTaken ((issuer, subject) 的唯一约束)。
func (m *Members) AddIdentity(ctx context.Context, userID account.UserID, fi account.FederatedIdentity) error {
	_, err := m.db.ExecContext(ctx, `INSERT INTO member_logins (member_id, issuer, subject, email, linked_at) VALUES (?, ?, ?, ?, ?)`,
		string(userID), fi.Provider, fi.Subject, nullable(fi.Email), time.Now().Unix())
	if sqlitedb.IsUniqueViolation(err) {
		return account.ErrIdentityTaken
	}
	if err != nil {
		return fmt.Errorf("embedapp: 加登录方式: %w", err)
	}
	return nil
}

// RemoveIdentity 本来就没有时返回 nil。
func (m *Members) RemoveIdentity(ctx context.Context, userID account.UserID, provider, subject string) error {
	if _, err := m.db.ExecContext(ctx, `DELETE FROM member_logins WHERE member_id = ? AND issuer = ? AND subject = ?`,
		string(userID), provider, subject); err != nil {
		return fmt.Errorf("embedapp: 去掉登录方式: %w", err)
	}
	return nil
}

// MarkDeleting 注销的第一步: 标成正在注销 (之后 GetUserByID 给出的 Enabled 恒为 false)。幂等。
func (m *Members) MarkDeleting(ctx context.Context, userID account.UserID) error {
	if _, err := m.db.ExecContext(ctx, `UPDATE members SET deleting = 1 WHERE id = ?`, string(userID)); err != nil {
		return fmt.Errorf("embedapp: 标记注销: %w", err)
	}
	return nil
}

// DeleteUser 删成员 (登录方式随外键级联删掉, 放在一个事务里显式删一遍, 不依赖连接是否开了外键)。幂等。
func (m *Members) DeleteUser(ctx context.Context, userID account.UserID) error {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("embedapp: 删成员: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	for _, q := range []string{`DELETE FROM member_logins WHERE member_id = ?`, `DELETE FROM members WHERE id = ?`} {
		if _, err := tx.ExecContext(ctx, q, string(userID)); err != nil {
			return fmt.Errorf("embedapp: 删成员: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("embedapp: 删成员: %w", err)
	}
	return nil
}

// errNoMemberRow 成员行不存在 (改资料时)。
var errNoMemberRow = errors.New("embedapp: 成员不存在")

// SetAvatar 改成员的头像 (应用自己的资料; 本地成员建号时没有头像)。
func (m *Members) SetAvatar(ctx context.Context, userID account.UserID, avatarURL string) error {
	res, err := m.db.ExecContext(ctx, `UPDATE members SET avatar_url = ? WHERE id = ?`, avatarURL, string(userID))
	if err != nil {
		return fmt.Errorf("embedapp: 改头像: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(errNoMemberRow, err)
	}
	return nil
}
