package signinapp

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 一张用户表 (app_users) 放两种账号, 交给两个入口的是两个不同的适配层, 各自只看得见自己那一种:
//
//   - LocalUsers 交给本地注册入口 (localaccount): 每条语句都带 kind = 'local'。第三方账号对它不存在 —— 读不到、
//     按邮箱与用户名找不到 —— 所以找回、设定码都碰不到第三方账号, 第三方账号永远设不上口令
//   - SocialAccounts 交给第三方登录入口 (sociallogin, account.Store): 每条语句都带 kind = 'social'
//
// 两个适配层故意是两个类型: 同一个类型同时充当两边的读取, 就会把第三方账号交给本地注册入口。
// 两边的注销 (account.Eraser) 也各自只动自己那一种, 交来另一种账号的编号时拒绝 (ErrWrongAccountKind), 什么都不动。

// 账号的种类 (kind 一列)。
const (
	KindLocal  = "local"
	KindSocial = "social"
)

// 账号的状态。只有 active 的能登录 (停用的、正在注销的 Enabled 为 false)。
const (
	stateActive    = "active"
	stateSuspended = "suspended"
	stateDeleting  = "deleting"
)

// 第三方账号的审批状态 (approval 一列, 先建、再审)。与 state 分开: 待审批的账号不是停用的 —— 它的登录走到 AfterSignIn,
// 由应用说明「等批准」, 而不是以 banned 失败。
const (
	approvalApproved = "approved"
	approvalPending  = "pending"
)

var (
	// ErrWrongAccountKind 交来的编号是另一种账号的 (例如把本地账号交给了第三方登录入口的注销)。什么都没动
	ErrWrongAccountKind = errors.New("signinapp: 这个编号是另一种账号的")
	// ErrNoSuchUser 没有这个编号的账号
	ErrNoSuchUser = errors.New("signinapp: 没有这个账号")
)

// UserTable 应用的用户表。Local、Social 是交给两个入口的适配层; 其余方法是应用自己的管理功能 (不分种类)。
type UserTable struct {
	db  *sql.DB
	now func() time.Time
}

// NewUserTable db 已执行过 Migrations。now 为 nil 时用 time.Now。
func NewUserTable(db *sql.DB, now func() time.Time) *UserTable {
	if now == nil {
		now = time.Now
	}
	return &UserTable{db: db, now: now}
}

// Local 交给本地注册入口的适配层 (只看本地账号)。
func (t *UserTable) Local() *LocalUsers { return &LocalUsers{t: t} }

// Social 交给第三方登录入口的适配层 (只看第三方账号)。新账号建好就能用。
func (t *UserTable) Social() *SocialAccounts {
	return &SocialAccounts{t: t, newApproval: approvalApproved}
}

// SocialNeedingApproval 同 Social, 新账号的审批状态是「待审批」(与账号同一条插入写进去, 见 SocialAccounts.createInTx)。
func (t *UserTable) SocialNeedingApproval() *SocialAccounts {
	return &SocialAccounts{t: t, newApproval: approvalPending}
}

// KindOf 账号是哪一种; 没有这个账号 → ErrNoSuchUser。
func (t *UserTable) KindOf(ctx context.Context, id account.UserID) (string, error) {
	var kind string
	err := t.db.QueryRowContext(ctx, `SELECT kind FROM app_users WHERE id = ?`, string(id)).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoSuchUser
	}
	if err != nil {
		return "", fmt.Errorf("signinapp: 读账号的种类: %w", err)
	}
	return kind, nil
}

// Suspend 管理员停用一个账号 (两种都行): 之后它登录不了 (第三方账号以 banned 失败, 本地账号以 account_disabled 失败),
// 已有的会话在下一次请求时失效 (每次请求都重新读 Enabled)。没有这个账号 → ErrNoSuchUser。
func (t *UserTable) Suspend(ctx context.Context, id account.UserID) error {
	res, err := t.db.ExecContext(ctx, `UPDATE app_users SET state = ? WHERE id = ? AND state = ?`, stateSuspended, string(id), stateActive)
	if err != nil {
		return fmt.Errorf("signinapp: 停用账号: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("signinapp: 停用账号: %w", err)
	}
	if n == 0 {
		if _, err := t.KindOf(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// ApproveSocial 管理员批准一个待审批的第三方账号: 下一次登录起给会话。已批准的照旧。没有这个第三方账号 → ErrNoSuchUser。
func (t *UserTable) ApproveSocial(ctx context.Context, id account.UserID) error {
	res, err := t.db.ExecContext(ctx, `UPDATE app_users SET approval = ? WHERE id = ? AND kind = 'social'`, approvalApproved, string(id))
	if err != nil {
		return fmt.Errorf("signinapp: 批准账号: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("signinapp: 批准账号: %w", err)
	}
	if n == 0 {
		return ErrNoSuchUser
	}
	return nil
}

// socialApproved 第三方账号批准了没有。没有这个第三方账号 → ErrNoSuchUser。
func (t *UserTable) socialApproved(ctx context.Context, id account.UserID) (bool, error) {
	var approval string
	err := t.db.QueryRowContext(ctx, `SELECT approval FROM app_users WHERE id = ? AND kind = 'social'`, string(id)).Scan(&approval)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNoSuchUser
	}
	if err != nil {
		return false, fmt.Errorf("signinapp: 读审批状态: %w", err)
	}
	return approval == approvalApproved, nil
}

// markDeleting 注销的第一步 (两个适配层的 MarkDeleting): 只动 kind 这一种。账号是另一种 → ErrWrongAccountKind, 什么都不动;
// 账号已不存在 (删用户之后重跑) → 什么都不做。kind 建号之后不变, 所以先核对、再改的两步之间不会变。
func (t *UserTable) markDeleting(ctx context.Context, id account.UserID, kind string) error {
	if err := t.refuseOtherKind(ctx, id, kind); err != nil {
		return err
	}
	if _, err := t.db.ExecContext(ctx, `UPDATE app_users SET state = ? WHERE id = ? AND kind = ?`, stateDeleting, string(id), kind); err != nil {
		return fmt.Errorf("signinapp: 停用: %w", err)
	}
	return nil
}

// refuseOtherKind 账号存在且是另一种 → ErrWrongAccountKind; 是这一种或不存在 → nil。
func (t *UserTable) refuseOtherKind(ctx context.Context, id account.UserID, kind string) error {
	got, err := t.KindOf(ctx, id)
	switch {
	case errors.Is(err, ErrNoSuchUser):
		return nil
	case err != nil:
		return err
	case got != kind:
		return fmt.Errorf("%w (%s 账号, 这里只收 %s 账号)", ErrWrongAccountKind, got, kind)
	}
	return nil
}

// LogSignIn 应用自己的登录记录 (业务数据的例子)。
func (t *UserTable) LogSignIn(ctx context.Context, id account.UserID, kind string, at time.Time) error {
	if _, err := t.db.ExecContext(ctx, `INSERT INTO app_sign_in_log (user_id, kind, at) VALUES (?, ?, ?)`, string(id), kind, at.Unix()); err != nil {
		return fmt.Errorf("signinapp: 记登录: %w", err)
	}
	return nil
}

// SignInCount 这个账号的登录记录有几条。
func (t *UserTable) SignInCount(ctx context.Context, id account.UserID) (int, error) {
	var n int
	if err := t.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_sign_in_log WHERE user_id = ?`, string(id)).Scan(&n); err != nil {
		return 0, fmt.Errorf("signinapp: 数登录记录: %w", err)
	}
	return n, nil
}

// eraseAppData 注销的最后一步 (DeleteHooks.After): 删应用自己的业务数据。幂等。
func (t *UserTable) eraseAppData(ctx context.Context, id account.UserID) error {
	if _, err := t.db.ExecContext(ctx, `DELETE FROM app_sign_in_log WHERE user_id = ?`, string(id)); err != nil {
		return fmt.Errorf("signinapp: 删登录记录: %w", err)
	}
	return nil
}

// inTx 在一个事务里做 f: f 返回错误时回滚 (回滚的错误一并交还), 否则提交。
func (t *UserTable) inTx(ctx context.Context, f func(tx *sql.Tx) error) error {
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		if rbErr := tx.Rollback(); rbErr != nil {
			return errors.Join(err, rbErr)
		}
		return err
	}
	return tx.Commit()
}

func nullable(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
