package localaccountsql_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/go-sql-driver/mysql"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/localaccounttest"

	"github.com/bukahou/akasha/pkg/idp/examples/dbtest"
)

// looseUsers 应用的用户表用 MySQL 8 的默认排序规则 (忽略大小写与重音): 换一种写法也找得到人, 交回的是存着的值。
type looseUsers struct{ db *sql.DB }

const looseUsersTable = `CREATE TABLE app_users (
  id             BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username       VARCHAR(64)  NULL UNIQUE,
  email          VARCHAR(255) NULL,
  email_verified TINYINT      NOT NULL DEFAULT 0
) DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci`

func (u looseUsers) seed(ctx context.Context, username, email string, verified bool) (account.UserID, error) {
	null := func(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
	res, err := u.db.ExecContext(ctx, "INSERT INTO app_users (username, email, email_verified) VALUES (?, ?, ?)", null(username), null(email), verified)
	if err != nil {
		return "", err
	}
	id, err := res.LastInsertId()
	return account.UserID(fmt.Sprint(id)), err
}

func (u looseUsers) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	query := "SELECT id, username FROM app_users WHERE username = ?"
	if id.Kind == localaccount.IdentifierEmail {
		query = "SELECT id, email FROM app_users WHERE email = ? AND email_verified = 1"
	}
	var userID, stored string
	err := u.db.QueryRowContext(ctx, query, id.Value).Scan(&userID, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return "", localaccount.IdentifierInfo{}, false, nil
	}
	if err != nil {
		return "", localaccount.IdentifierInfo{}, false, err
	}
	return account.UserID(userID), localaccount.IdentifierInfo{Kind: id.Kind, Value: stored, Verified: true}, true, nil
}

func (u looseUsers) ListIdentifiers(ctx context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	var username, email sql.NullString
	var verified bool
	err := u.db.QueryRowContext(ctx, "SELECT username, email, email_verified FROM app_users WHERE CAST(id AS CHAR) = ?", string(id)).Scan(&username, &email, &verified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []localaccount.IdentifierInfo
	if username.Valid {
		out = append(out, localaccount.IdentifierInfo{Kind: localaccount.IdentifierUsername, Value: username.String, Verified: true})
	}
	if email.Valid {
		out = append(out, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: email.String, Verified: verified})
	}
	return out, nil
}

func (u looseUsers) SaveIdentifier(ctx context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	query, args := "UPDATE app_users SET username = ? WHERE id = ?", []any{info.Value, string(id)}
	if info.Kind == localaccount.IdentifierEmail {
		query, args = "UPDATE app_users SET email = ?, email_verified = ? WHERE id = ?", []any{info.Value, info.Verified, string(id)}
	}
	_, err := u.db.ExecContext(ctx, query, args...)
	var me *mysql.MySQLError
	if errors.As(err, &me) && me.Number == 1062 {
		return localaccount.NewError(localaccount.CodeUsernameTaken, "用户名已被占用")
	}
	return err
}

// 标识存储的契约在忽略大小写与重音的表上照样成立 —— 前提是交回存着的值。
func TestIdentifiers_忽略大小写与重音的表(t *testing.T) {
	db := dbtest.Scratch(t, dbtest.MySQL)
	if _, err := db.ExecContext(t.Context(), looseUsersTable); err != nil {
		t.Fatal(err)
	}
	u := looseUsers{db}
	localaccounttest.RunIdentifierStore(t, func(t *testing.T) localaccounttest.IdentifierFixture {
		if _, err := db.ExecContext(t.Context(), "DELETE FROM app_users"); err != nil {
			t.Fatal(err)
		}
		return localaccounttest.IdentifierFixture{Store: u, Seed: u.seed}
	})
	// 这张表确实把形近的邮箱当成同一个 (否则上面没有测到这种情形)
	id, err := u.seed(t.Context(), "", "alice@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"Alice@example.com", "àlice@example.com"} {
		if got, info, found, err := u.FindByIdentifier(t.Context(), localaccount.Identifier{Kind: localaccount.IdentifierEmail, Value: v}); err != nil || !found || got != id || info.Value != "alice@example.com" {
			t.Errorf("找 %s: (%q, %+v, %v, %v)", v, got, info, found, err)
		}
	}
}
