package mcpapp

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

const noteSchema = `
CREATE TABLE app_notes (
  id         INTEGER PRIMARY KEY,
  user_id    TEXT    NOT NULL,
  text       TEXT    NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX app_notes_user ON app_notes (user_id);
`

// noteTable 便签: 每条语句都带是谁的。
type noteTable struct{ db *sql.DB }

const maxListedNotes = 100

// latest 最近的便签, 新的在前。
func (t *noteTable) latest(ctx context.Context, owner account.UserID) ([]string, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT text FROM app_notes WHERE user_id = ? ORDER BY id DESC LIMIT ?`, string(owner), maxListedNotes)
	if err != nil {
		return nil, fmt.Errorf("mcpapp: 读便签: %w", err)
	}
	defer rows.Close()
	notes := []string{}
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, fmt.Errorf("mcpapp: 读便签: %w", err)
		}
		notes = append(notes, text)
	}
	return notes, rows.Err()
}

func (t *noteTable) add(ctx context.Context, owner account.UserID, text string) error {
	if _, err := t.db.ExecContext(ctx, `INSERT INTO app_notes (user_id, text, created_at) VALUES (?, ?, ?)`, string(owner), text, time.Now().Unix()); err != nil {
		return fmt.Errorf("mcpapp: 写便签: %w", err)
	}
	return nil
}

func (t *noteTable) eraseAll(ctx context.Context, owner account.UserID) error {
	if _, err := t.db.ExecContext(ctx, `DELETE FROM app_notes WHERE user_id = ?`, string(owner)); err != nil {
		return fmt.Errorf("mcpapp: 删便签: %w", err)
	}
	return nil
}
