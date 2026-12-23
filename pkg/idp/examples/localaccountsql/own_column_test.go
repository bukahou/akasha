package localaccountsql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"
)

// 口令放在应用自己的用户表里 (口令列可空, 没有口令 = NULL 或空串): PasswordStore 说明里给的那条带条件的 UPDATE
// 在三种数据库上过同一组契约。

type ownColumn struct{ db *sql.DB }

func (o ownColumn) exec(ctx context.Context, query string, args ...any) (bool, error) {
	res, err := o.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (o ownColumn) LoadPassword(ctx context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	var (
		rec     localaccount.PasswordRecord
		hash    sql.NullString
		changed sql.NullInt64
	)
	err := o.db.QueryRowContext(ctx, "SELECT password_hash, must_change, changed_at FROM app_users WHERE id = ?", string(id)).Scan(&hash, &rec.MustChange, &changed)
	if errors.Is(err, sql.ErrNoRows) {
		return localaccount.PasswordRecord{}, nil
	}
	rec.Hash = hash.String
	if changed.Valid {
		rec.ChangedAt = time.Unix(changed.Int64, 0).UTC()
	}
	return rec, err
}

func (o ownColumn) SavePassword(ctx context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	return o.exec(ctx, "UPDATE app_users SET password_hash = ?, must_change = ?, changed_at = ? WHERE id = ? AND COALESCE(password_hash, '') = ?",
		rec.Hash, rec.MustChange, rec.ChangedAt.Unix(), string(id), oldHash)
}

func (o ownColumn) UpgradePasswordHash(ctx context.Context, id account.UserID, oldHash, newHash string) (bool, error) {
	return o.exec(ctx, "UPDATE app_users SET password_hash = ? WHERE id = ? AND password_hash = ?", newHash, string(id), oldHash)
}

func (o ownColumn) RemovePassword(ctx context.Context, id account.UserID) error {
	_, err := o.exec(ctx, "UPDATE app_users SET password_hash = NULL, must_change = 0, changed_at = NULL WHERE id = ?", string(id))
	return err
}

func TestPasswords_应用自己的口令列(t *testing.T) {
	for _, b := range backends {
		if b.name == "mysql_time_zone_+09:00" {
			continue
		}
		t.Run(b.name, func(t *testing.T) {
			db := b.open(t)
			if _, err := db.ExecContext(t.Context(), `CREATE TABLE app_users (id VARCHAR(64) PRIMARY KEY, password_hash VARCHAR(255) NULL,
				must_change INTEGER NOT NULL DEFAULT 0, changed_at BIGINT NULL)`); err != nil {
				t.Fatal(err)
			}
			for name, empty := range map[string]any{"没有口令是 NULL": nil, "没有口令是空串": ""} {
				t.Run(name, func(t *testing.T) {
					localaccounttest.RunPasswordStore(t, func(*testing.T) localaccounttest.PasswordFixture {
						return localaccounttest.PasswordFixture{Store: ownColumn{db}, Seed: func(ctx context.Context) (account.UserID, error) {
							id := fmt.Sprintf("u-%d", seededUsers.Add(1))
							_, err := db.ExecContext(ctx, "INSERT INTO app_users (id, password_hash) VALUES (?, ?)", id, empty)
							return account.UserID(id), err
						}}
					})
				})
			}
		})
	}
}
