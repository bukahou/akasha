package sqlstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/internal/deadlock"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// Store 本地账号模块的 database/sql 实现: 一个类型实现口令、流程状态、计数、码、会话、纪元六个接口
// (方法名都带着对象, 不撞名), 应用按需把它交给 Config 的各个字段。表见 Dialect.Migrations。
type Store struct {
	db  *sql.DB
	d   Dialect
	now func() time.Time
}

var (
	_ localaccount.PasswordStore = (*Store)(nil)
	_ localaccount.FlowStore     = (*Store)(nil)
	_ localaccount.CounterStore  = (*Store)(nil)
	_ localaccount.CodeStore     = (*Store)(nil)
	_ localaccount.SessionStore  = (*Store)(nil)
	_ localaccount.EpochStore    = (*Store)(nil)
)

// Option 构造的可选项。
type Option func(*Store)

// WithClock 换时钟 (测试用): 流程的过期、会话的有效按它算。
func WithClock(now func() time.Time) Option { return func(s *Store) { s.now = now } }

// NewStore db 是应用打开的连接 (表已由应用的迁移建好; 启动时用 CheckSchema 核对版本)。不做 I/O。
func NewStore(db *sql.DB, d Dialect, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, errNoDB
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	s := &Store{db: db, d: d, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s, nil
}

// exec 一条自动提交的写, 返回受影响行数; 被数据库选成死锁的牺牲者时重来一次。
func (s *Store) exec(ctx context.Context, query string, args ...any) (int64, error) {
	var n int64
	err := deadlock.RetryOnce(func() error {
		res, err := s.db.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

// writeThenRead 一条带条件的 UPDATE 与随后读回它写的那一行, 在同一个原子区间里 (别的请求插不进两者之间):
// SQLite 是一条带 RETURNING 的语句 (write + " RETURNING " + cols); MySQL 是一个事务, 写先拿到行锁, 读在锁里
// (read 的条件要定位到同一行)。写没有匹配到任何行时 wrote 为 false、dest 不动。
func (s *Store) writeThenRead(ctx context.Context, write string, writeArgs []any, cols, read string, readArgs []any, dest ...any) (wrote bool, err error) {
	if s.d.returning {
		return s.queryReturning(ctx, write, writeArgs, cols, dest)
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		wrote = false // 死锁之后整个重来
		res, err := tx.ExecContext(ctx, write, writeArgs...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		wrote = true
		return tx.QueryRowContext(ctx, "SELECT "+cols+" "+read+" FOR UPDATE", readArgs...).Scan(dest...)
	})
	return wrote && err == nil, err
}

// upsertThenRead 一条「插入, 已有就更新」与随后读回那一行, 在同一个原子区间里 (做法同 writeThenRead)。写过之后那一行一定在,
// 所以不看受影响行数: 更新没有改变任何一列时 MySQL 报 0。
func (s *Store) upsertThenRead(ctx context.Context, upsert string, args []any, cols, read string, readArgs []any, dest ...any) error {
	if s.d.returning {
		wrote, err := s.queryReturning(ctx, upsert, args, cols, dest)
		if err == nil && !wrote {
			return errors.New("插入或更新没有交回那一行")
		}
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, upsert, args...); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, "SELECT "+cols+" "+read+" FOR UPDATE", readArgs...).Scan(dest...)
	})
}

func (s *Store) queryReturning(ctx context.Context, write string, args []any, cols string, dest []any) (bool, error) {
	err := s.db.QueryRowContext(ctx, write+" RETURNING "+cols, args...).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// inTx 一个读已提交的事务: 一致性靠写拿到的行锁, 不靠快照; 可重复读的间隙锁会让并发改唯一索引列 (会话的轮换)、清理与
// 写入互相死锁。读已提交下仍可能死锁 (锁几行的次序不同), 被选成牺牲者时整个事务重来一次。
func (s *Store) inTx(ctx context.Context, f func(tx *sql.Tx) error) error {
	return deadlock.RetryOnce(func() error {
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }() // 提交之后再回滚是空操作
		if err := f(tx); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// 时刻存成 UTC 的 Unix 秒 (整数)。列里的值都是整秒 E, 与任意时刻 t 比较时: E > t ⇔ E > floor(t) (写入与「未过期」
// 用 unixFloor); E < t ⇔ E < ceil(t) (清理的「早于截止时刻」用 unixCeil)。比较结果与拿完整的 t 比相同。

func unixFloor(t time.Time) int64 { return t.Unix() }

func unixCeil(t time.Time) int64 {
	s := t.Unix()
	if t.Nanosecond() > 0 {
		s++
	}
	return s
}

func timeOf(sec int64) time.Time { return time.Unix(sec, 0).UTC() }

// nullableUnix 零值的时刻存 NULL。
func nullableUnix(t time.Time) sql.NullInt64 {
	if t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: unixFloor(t), Valid: true}
}

// nullableHash 没有的哈希存 NULL (空串在唯一索引里会相撞)。
func nullableHash(h []byte) any {
	if len(h) == 0 {
		return nil
	}
	return h
}

func timeOrZero(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return timeOf(v.Int64)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// newID 存储生成的编号: 128 位随机数的十六进制。
func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read 不会失败 (Go 1.24 起失败即进程崩溃)
	return hex.EncodeToString(b[:])
}

// clip 给人看的字段截到 max 字节以内 (不切开一个字符): 设备描述来自客户端, 超长不该让建会话失败。
func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func wrap(what string, err error) error {
	return fmt.Errorf("localaccount/sqlstore: %s: %w", what, err)
}
