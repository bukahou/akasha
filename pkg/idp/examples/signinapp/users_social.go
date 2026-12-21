package signinapp

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// SocialAccounts 交给第三方登录入口的适配层: 用户与上游身份 (account.Store)、注销时停用与删除 (account.Eraser)。
// 每条语句都带 kind = 'social': 本地账号对第三方登录入口不存在 (按编号读不到, 用户名不算被占)。
type SocialAccounts struct{ t *UserTable }

var (
	_ account.Store  = (*SocialAccounts)(nil)
	_ account.Eraser = (*SocialAccounts)(nil)
)

// GetIdentity 按 (上游身份键, 上游编号) 找第三方账号的上游身份; 没有返回 nil 与 nil。
func (s *SocialAccounts) GetIdentity(ctx context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	var (
		fi      account.FederatedIdentity
		userID  string
		created int64
	)
	err := s.t.db.QueryRowContext(ctx, `SELECT i.id, i.user_id, i.provider, i.subject, COALESCE(i.email, ''), i.created_at
		FROM app_social_identities i JOIN app_users u ON u.id = i.user_id AND u.kind = 'social'
		WHERE i.provider = ? AND i.subject = ?`, provider, subject).
		Scan(&fi.ID, &userID, &fi.Provider, &fi.Subject, &fi.Email, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("signinapp: 取上游身份: %w", err)
	}
	fi.UserID, fi.CreatedAt = account.UserID(userID), time.Unix(created, 0).UTC()
	return &fi, nil
}

// GetUserByID 第三方账号; 没有这个第三方账号 (包括编号属于本地账号) 时返回 nil 与 nil。
func (s *SocialAccounts) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	var (
		u        account.User
		username sql.NullString
		verified int64
		state    string
	)
	err := s.t.db.QueryRowContext(ctx, `SELECT internal_id, username, COALESCE(email, ''), email_verified, display_name, avatar_url, state
		FROM app_users WHERE id = ? AND kind = 'social'`, string(id)).
		Scan(&u.InternalID, &username, &u.Email, &verified, &u.Name, &u.AvatarURL, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("signinapp: 读第三方账号: %w", err)
	}
	u.ID, u.Username, u.EmailVerified, u.Enabled = id, username.String, verified != 0, state == stateActive
	return &u, nil
}

// ExistsUsername 用户名有没有被第三方账号占用 (本地账号的用户名是另一套, 不算)。
func (s *SocialAccounts) ExistsUsername(ctx context.Context, username string) (bool, error) {
	var n int
	if err := s.t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_users WHERE kind = 'social' AND username = ?`, username).Scan(&n); err != nil {
		return false, fmt.Errorf("signinapp: 查用户名: %w", err)
	}
	return n > 0, nil
}

// CreateUserWithIdentity 第三方账号与它的上游身份在一个事务里建; 同一个上游身份已有账号、或稳定键已被占用时两行都不留。
// 稳定键已被占用时返回的错误包着 account.ErrInternalIDTaken。
func (s *SocialAccounts) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	err := s.createInTx(ctx, u, fi)
	if err == nil {
		return nil
	}
	// 撞了哪个约束不按驱动的错误码猜: 事务结束之后重查稳定键
	var one int
	switch qerr := s.t.db.QueryRowContext(ctx, `SELECT 1 FROM app_users WHERE internal_id = ?`, u.InternalID).Scan(&one); {
	case qerr == nil:
		return fmt.Errorf("%w: %w", account.ErrInternalIDTaken, err)
	case errors.Is(qerr, sql.ErrNoRows):
		return err
	default:
		return fmt.Errorf("%w (重查稳定键也失败了: %w)", err, qerr)
	}
}

func (s *SocialAccounts) createInTx(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	id := rand.Text()
	now := s.t.now().Unix()
	state := stateActive
	if !u.Enabled {
		state = stateSuspended
	}
	var identityID int64
	err := s.t.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_users
			(id, kind, username, email, email_verified, display_name, avatar_url, internal_id, state, created_at)
			VALUES (?, 'social', ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, nullable(u.Username), nullable(u.Email), boolInt(u.EmailVerified), u.Name, u.AvatarURL, u.InternalID, state, now); err != nil {
			return fmt.Errorf("signinapp: 建第三方账号: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO app_social_identities (user_id, provider, subject, email, created_at)
			VALUES (?, ?, ?, ?, ?) RETURNING id`, id, fi.Provider, fi.Subject, nullable(fi.Email), now).Scan(&identityID); err != nil {
			return fmt.Errorf("signinapp: 建上游身份: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	u.ID = account.UserID(id)
	fi.ID, fi.UserID, fi.CreatedAt = identityID, u.ID, time.Unix(now, 0).UTC()
	return nil
}

// UpdateProfile 每次经上游登录时用上游这次给的资料覆盖 (用户名与状态不动)。
func (s *SocialAccounts) UpdateProfile(ctx context.Context, id account.UserID, p account.Profile) error {
	if _, err := s.t.db.ExecContext(ctx, `UPDATE app_users SET email = ?, email_verified = ?, display_name = ?, avatar_url = ?
		WHERE id = ? AND kind = 'social'`, nullable(p.Email), boolInt(p.EmailVerified), p.Name, p.AvatarURL, string(id)); err != nil {
		return fmt.Errorf("signinapp: 改第三方账号的资料: %w", err)
	}
	return nil
}

// MarkDeleting 注销的第一步: 标成「正在注销」(之后 Enabled 恒为 false)。编号属于本地账号 → ErrWrongAccountKind,
// 什么都不动 —— 注销停在这一步, 后面的删用户与应用删业务数据 (DeleteHooks.After) 都不会跑; 账号已不存在
// (删用户成功、After 失败之后重跑) → 什么都不做, 编排接着往下走。
func (s *SocialAccounts) MarkDeleting(ctx context.Context, id account.UserID) error {
	return s.t.markDeleting(ctx, id, KindSocial)
}

// DeleteUser 在一个事务里删第三方账号的上游身份与用户行。幂等。
func (s *SocialAccounts) DeleteUser(ctx context.Context, id account.UserID) error {
	return s.t.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_social_identities WHERE user_id IN
			(SELECT id FROM app_users WHERE id = ? AND kind = 'social')`, string(id)); err != nil {
			return fmt.Errorf("signinapp: 删上游身份: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM app_users WHERE id = ? AND kind = 'social'`, string(id)); err != nil {
			return fmt.Errorf("signinapp: 删第三方账号: %w", err)
		}
		return nil
	})
}
