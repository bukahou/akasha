package embedapp

import (
	"context"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"

	"github.com/bukahou/akasha/pkg/idp/examples/sqlitedb"
)

// 成员表上给身份内核的绑定、解绑与注销用的接口: 上游身份关联的列出 / 加 / 删, 注销时的停用与删除。

var (
	_ account.IdentityLinker = (*Members)(nil)
	_ account.Eraser         = (*Members)(nil)
)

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
