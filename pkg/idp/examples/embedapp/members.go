package embedapp

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 成员: 这个应用自己的用户模型, 故意与 akasha 不同 —— 编号是 UUID 字符串、没有用户名、
// 状态是三种 (active / suspended / invited)。库只看 account.User 这个最小视图, 由 Members 映射过去:
// 只有 active 且不在注销中的成员 Enabled (invited 还没完成加入, suspended 被管理员停用, 都不能经身份内核登录与授权)。

// 成员的状态。
const (
	StateActive    = "active"
	StateSuspended = "suspended"
	StateInvited   = "invited"
)

// Members 成员表 (members、member_logins) 上的 account.Store 实现。
type Members struct{ db *sql.DB }

var _ account.Store = (*Members)(nil)

// NewMembers db 已执行过 Migrations。
func NewMembers(db *sql.DB) *Members { return &Members{db: db} }

// GetIdentity provider 是上游的身份键 (这个应用沿用上游的 issuer 网址)。
func (m *Members) GetIdentity(ctx context.Context, provider, subject string) (*account.FederatedIdentity, error) {
	var (
		fi       account.FederatedIdentity
		memberID string
		linked   int64
	)
	err := m.db.QueryRowContext(ctx, `SELECT id, member_id, issuer, subject, COALESCE(email, ''), linked_at
		FROM member_logins WHERE issuer = ? AND subject = ?`, provider, subject).
		Scan(&fi.ID, &memberID, &fi.Provider, &fi.Subject, &fi.Email, &linked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("embedapp: 取成员的登录方式: %w", err)
	}
	fi.UserID, fi.CreatedAt = account.UserID(memberID), time.Unix(linked, 0).UTC()
	return &fi, nil
}

func (m *Members) GetUserByID(ctx context.Context, id account.UserID) (*account.User, error) {
	var (
		u             account.User
		memberID      string
		emailVerified int64
		state         string
		deleting      int64
	)
	err := m.db.QueryRowContext(ctx, `SELECT id, stable_key, display_name, COALESCE(email, ''), email_verified, avatar_url, state, deleting
		FROM members WHERE id = ?`, string(id)).
		Scan(&memberID, &u.InternalID, &u.Name, &u.Email, &emailVerified, &u.AvatarURL, &state, &deleting)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("embedapp: 取成员: %w", err)
	}
	// 正在注销的成员不能再用 (注销编排的第一步之后)
	u.ID, u.EmailVerified, u.Enabled = account.UserID(memberID), emailVerified != 0, state == StateActive && deleting == 0
	return &u, nil
}

// ExistsUsername 这个应用没有用户名 (账号策略的 Username 返回空串), 永远没被占用。
func (m *Members) ExistsUsername(context.Context, string) (bool, error) { return false, nil }

// CreateUserWithIdentity 新成员与它的登录方式在一个事务里建; 同一个上游身份已关联、或稳定键已属于别的成员时两行都不留。
// 稳定键已被占用时返回的错误包着 account.ErrInternalIDTaken (身份内核据此改用随机值再建)。u.Username 不存 (没有这一列)。
func (m *Members) CreateUserWithIdentity(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	err := m.createInTx(ctx, u, fi)
	if err == nil {
		return nil
	}
	// 撞了哪个约束不按驱动的错误码猜: 事务结束之后重查稳定键
	var one int
	switch qerr := m.db.QueryRowContext(ctx, `SELECT 1 FROM members WHERE stable_key = ?`, u.InternalID).Scan(&one); {
	case qerr == nil:
		return fmt.Errorf("%w: %w", account.ErrInternalIDTaken, err)
	case errors.Is(qerr, sql.ErrNoRows):
		return err
	default:
		return fmt.Errorf("%w (重查稳定键也失败了: %w)", err, qerr)
	}
}

func (m *Members) createInTx(ctx context.Context, u *account.User, fi *account.FederatedIdentity) error {
	id := newMemberID()
	now := time.Now().Unix()
	state := StateActive
	if !u.Enabled {
		state = StateSuspended
	}
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("embedapp: 建成员: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
	if _, err := tx.ExecContext(ctx, `INSERT INTO members (id, stable_key, display_name, email, email_verified, avatar_url, state, joined_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, u.InternalID, u.Name, nullable(u.Email), boolInt(u.EmailVerified), u.AvatarURL, state, now); err != nil {
		return fmt.Errorf("embedapp: 建成员: %w", err)
	}
	var loginID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO member_logins (member_id, issuer, subject, email, linked_at)
		VALUES (?, ?, ?, ?, ?) RETURNING id`, id, fi.Provider, fi.Subject, nullable(fi.Email), now).Scan(&loginID); err != nil {
		return fmt.Errorf("embedapp: 建成员的登录方式: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("embedapp: 建成员: %w", err)
	}
	u.ID = account.UserID(id)
	fi.ID, fi.UserID, fi.CreatedAt = loginID, u.ID, time.Unix(now, 0).UTC()
	return nil
}

func (m *Members) UpdateProfile(ctx context.Context, userID account.UserID, p account.Profile) error {
	if _, err := m.db.ExecContext(ctx, `UPDATE members SET display_name = ?, email = ?, email_verified = ?, avatar_url = ? WHERE id = ?`,
		p.Name, nullable(p.Email), boolInt(p.EmailVerified), p.AvatarURL, string(userID)); err != nil {
		return fmt.Errorf("embedapp: 改成员资料: %w", err)
	}
	return nil
}

// SetState 管理员改成员的状态 (停用、恢复)。没有这个成员时返回 ErrNoSuchMember。
func (m *Members) SetState(ctx context.Context, id account.UserID, state string) error {
	res, err := m.db.ExecContext(ctx, `UPDATE members SET state = ? WHERE id = ?`, state, string(id))
	if err != nil {
		return fmt.Errorf("embedapp: 改成员状态: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("embedapp: 改成员状态: %w", err)
	}
	if n == 0 {
		return ErrNoSuchMember
	}
	return nil
}

// ErrNoSuchMember 没有这个编号的成员。
var ErrNoSuchMember = errors.New("embedapp: 没有这个成员")

// newMemberID 随机 UUID (v4)。
func newMemberID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read 不会失败 (Go 1.24 起失败即进程崩溃)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func nullable(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
