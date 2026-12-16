package eventlog

import (
	"context"
	"database/sql"
	"errors"
)

// Source is how far one transcript file was read.
type Source struct {
	Path   string
	Offset int64 // bytes read, always at a line boundary
	Size   int64
	MTime  int64  // unix nanoseconds
	Anchor string // fingerprint immediately before Offset
}

// Source returns the read state of path. ok is false for a new file.
func (l *Log) Source(ctx context.Context, path string) (s Source, ok bool, err error) {
	s.Path = path
	err = l.db.QueryRowContext(ctx, `SELECT offset, size, mtime, coalesce(anchor, '')
		FROM sources LEFT JOIN source_anchors USING (path) WHERE path = ?`, path).
		Scan(&s.Offset, &s.Size, &s.MTime, &s.Anchor)
	if errors.Is(err, sql.ErrNoRows) {
		return s, false, nil
	}
	return s, err == nil, err
}

// Batch is what one read of a source adds.
type Batch struct {
	Source   Source
	Sessions []Session // merged into existing rows; empty fields change nothing
	Turns    []Turn    // Seq is assigned here, in order, per session
}

// Apply writes a batch in one transaction, so the turns and the new read
// offset commit together. A turn whose key is already stored, or was
// forgotten, is skipped. Apply returns the number of turns added.
func (l *Log) Apply(ctx context.Context, b Batch) (added int, err error) {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer rollback(tx, &err)
	touched := map[string]bool{}
	for _, s := range b.Sessions {
		if err := mergeSession(ctx, tx, s); err != nil {
			return 0, err
		}
		touched[s.ID] = true
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO turns (session_id, seq, at, role, kind, tool, ref, key, text)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?8, ? WHERE NOT EXISTS (SELECT 1 FROM forgotten WHERE key = ?8)
		ON CONFLICT DO NOTHING`)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, ins.Close()) }()
	toolOf, err := tx.PrepareContext(ctx, `SELECT tool FROM turns WHERE ref = ? AND kind = 'tool_use' LIMIT 1`)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, toolOf.Close()) }()
	next := map[string]int{}
	for _, t := range b.Turns {
		if _, ok := next[t.SessionID]; !ok {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM turns WHERE session_id = ?`,
				t.SessionID).Scan(&n); err != nil {
				return 0, err
			}
			next[t.SessionID] = n
		}
		if t.Tool == "" && t.Ref != "" && t.Kind == "tool_result" {
			if err := toolOf.QueryRowContext(ctx, t.Ref).Scan(&t.Tool); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return 0, err
			}
		}
		res, err := ins.ExecContext(ctx, t.SessionID, next[t.SessionID]+1, t.At, t.Role, t.Kind, t.Tool, t.Ref, t.Key, t.Text)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return 0, err
		} else if n == 0 {
			continue // already stored, or forgotten
		}
		next[t.SessionID]++
		touched[t.SessionID] = true
		added++
	}
	for id := range touched {
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET
			turns   = (SELECT count(*) FROM turns WHERE session_id = ?1),
			started = coalesce((SELECT min(at) FROM turns WHERE session_id = ?1), started),
			ended   = coalesce((SELECT max(at) FROM turns WHERE session_id = ?1), ended)
			WHERE id = ?1`, id); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sources (path, offset, size, mtime) VALUES (?,?,?,?)
		ON CONFLICT (path) DO UPDATE SET offset = excluded.offset, size = excluded.size, mtime = excluded.mtime`,
		b.Source.Path, b.Source.Offset, b.Source.Size, b.Source.MTime); err != nil {
		return 0, err
	}
	if b.Source.Anchor != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_anchors (path, anchor) VALUES (?,?)
			ON CONFLICT (path) DO UPDATE SET anchor = excluded.anchor`, b.Source.Path, b.Source.Anchor); err != nil {
			return 0, err
		}
	} else if _, err := tx.ExecContext(ctx, `DELETE FROM source_anchors WHERE path = ?`, b.Source.Path); err != nil {
		return 0, err
	}
	return added, tx.Commit()
}

func mergeSession(ctx context.Context, tx *sql.Tx, s Session) error {
	if s.Title != "" {
		var forgotten bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM forgotten WHERE key = ?)`,
			titleKey(s.ID, s.Title)).Scan(&forgotten); err != nil {
			return err
		}
		if forgotten {
			s.Title = ""
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, parent, source, project, cwd, title)
		VALUES (?1, ?2, ?3, ?4, ?5, ?6)
		ON CONFLICT (id) DO UPDATE SET
			parent  = CASE WHEN ?2 != '' THEN ?2 ELSE parent END,
			project = CASE WHEN project = '' THEN ?4 ELSE project END,
			cwd     = CASE WHEN cwd = '' THEN ?5 ELSE cwd END,
			title   = CASE WHEN ?6 != '' THEN ?6 ELSE title END`,
		s.ID, s.Parent, s.Source, s.Project, s.CWD, s.Title)
	return err
}
