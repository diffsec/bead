package eventlog

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

// Matching returns every turn whose text contains needle, ignoring case,
// and the ids of sessions whose title contains it.
func (l *Log) Matching(ctx context.Context, needle string) (_ []Turn, titles []string, err error) {
	if strings.TrimSpace(needle) == "" {
		return nil, nil, errors.New("forget: the text to match is empty")
	}
	rows, err := l.db.QueryContext(ctx, `SELECT session_id, seq, at, role, kind, tool, ref, key, text
		FROM turns WHERE instr(lower(text), lower(?)) > 0 ORDER BY at`, needle)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var out []Turn
	for rows.Next() {
		var t Turn
		if err := rows.Scan(&t.SessionID, &t.Seq, &t.At, &t.Role, &t.Kind, &t.Tool, &t.Ref, &t.Key, &t.Text); err != nil {
			return nil, nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	trows, err := l.db.QueryContext(ctx, `SELECT id FROM sessions WHERE instr(lower(title), lower(?)) > 0`, needle)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, trows.Close()) }()
	for trows.Next() {
		var id string
		if err := trows.Scan(&id); err != nil {
			return nil, nil, err
		}
		titles = append(titles, id)
	}
	return out, titles, trows.Err()
}

// Forget deletes every turn that contains needle and clears session
// titles that contain it. It records the deleted keys, so a later read of
// the same transcript does not add them again. It then checkpoints the
// WAL, so the deleted text leaves the WAL file too. It returns the number
// of turns deleted.
func (l *Log) Forget(ctx context.Context, needle string) (n int, err error) {
	turns, titles, err := l.Matching(ctx, needle)
	if err != nil {
		return 0, err
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollback(tx, &err)
	sessions := map[string]bool{}
	for _, t := range turns {
		if _, err := tx.ExecContext(ctx, `DELETE FROM turns WHERE key = ?`, t.Key); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO forgotten (key) VALUES (?)`, t.Key); err != nil {
			return 0, err
		}
		sessions[t.SessionID] = true
	}
	for _, id := range titles {
		var title string
		if err := tx.QueryRowContext(ctx, `SELECT title FROM sessions WHERE id = ?`, id).Scan(&title); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO forgotten (key) VALUES (?)`, titleKey(id, title)); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET title = '' WHERE id = ?`, id); err != nil {
			return 0, err
		}
	}
	for id := range sessions {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET turns = (SELECT count(*) FROM turns WHERE session_id = ?1)
			WHERE id = ?1`, id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if _, err := l.db.ExecContext(ctx, `INSERT INTO turns_fts (turns_fts) VALUES ('optimize')`); err != nil {
		return len(turns), err
	}
	_, err = l.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return len(turns), err
}

func titleKey(id, title string) string {
	return fmt.Sprintf("title:%s:%x", id, sha256.Sum256([]byte(title)))
}
