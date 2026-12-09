package eventlog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// SessionFilter selects sessions. Empty fields match everything.
type SessionFilter struct {
	Project string
	Since   string // RFC 3339 date or time, compared as text
	Until   string
	Limit   int
}

// Sessions lists sessions, newest first.
func (l *Log) Sessions(ctx context.Context, f SessionFilter) (_ []Session, err error) {
	rows, err := l.db.QueryContext(ctx, `SELECT id, parent, source, project, cwd, title, started, ended, turns
		FROM sessions
		WHERE turns > 0 AND (?1 = '' OR project = ?1) AND (?2 = '' OR ended >= ?2) AND (?3 = '' OR started < ?3)
		ORDER BY started DESC LIMIT ?4`, f.Project, f.Since, f.Until, limit(f.Limit, 50))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var out []Session
	for rows.Next() {
		var s Session
		if err := rows.Scan(&s.ID, &s.Parent, &s.Source, &s.Project, &s.CWD, &s.Title, &s.Started, &s.Ended, &s.Turns); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func limit(n, def int) int {
	if n <= 0 {
		return def
	}
	return min(n, 500)
}

// SearchQuery is a full-text search.
type SearchQuery struct {
	Text           string // FTS5 syntax; plain words also work
	Project        string
	Session        string // a session id or a unique prefix of one
	ExcludeSession string
	Kind           string // text | thinking | tool_use | tool_result | summary
	Role           string
	Since, Until   string
	Recent         bool // order by time, newest first, instead of by rank
	Limit          int
}

// Hit is one search result.
type Hit struct {
	SessionID, At, Role, Kind, Tool, Project, Title, Snippet string
	Seq                                                      int
}

// Search runs a full-text search. If the text is not valid FTS5 syntax,
// Search quotes each word and tries again, so "db-port?" works. The words
// are joined with AND, as plain FTS5 words are.
func (l *Log) Search(ctx context.Context, q SearchQuery) ([]Hit, error) {
	if strings.TrimSpace(q.Text) == "" {
		return nil, errors.New("search: the query is empty")
	}
	sess, err := l.resolveOptional(ctx, q.Session)
	if err != nil {
		return nil, err
	}
	hits, err := l.search(ctx, q, q.Text, sess)
	if err == nil || ctx.Err() != nil {
		return hits, err
	}
	// FTS5 reports bad syntax in several ways, for example "no such
	// column" for "port: 5434", so any failure gets one quoted retry.
	if hits, qerr := l.search(ctx, q, quoteTerms(q.Text), sess); qerr == nil {
		return hits, nil
	}
	return nil, err
}

var wordRe = regexp.MustCompile(`[\p{L}\p{N}_]+`)

func quoteTerms(s string) string {
	words := wordRe.FindAllString(s, -1)
	for i, w := range words {
		words[i] = `"` + w + `"`
	}
	return strings.Join(words, " ")
}

func (l *Log) search(ctx context.Context, q SearchQuery, match, sess string) (_ []Hit, err error) {
	order := "bm25(turns_fts)"
	if q.Recent {
		order = "t.at DESC"
	}
	rows, err := l.db.QueryContext(ctx, `SELECT t.session_id, t.seq, t.at, t.role, t.kind, t.tool, s.project, s.title,
			snippet(turns_fts, 0, '«', '»', ' … ', 40)
		FROM turns_fts
		JOIN turns t ON t.rowid = turns_fts.rowid
		JOIN sessions s ON s.id = t.session_id
		WHERE turns_fts MATCH ?1
			AND (?2 = '' OR s.project = ?2) AND (?3 = '' OR t.session_id = ?3)
			AND (?4 = '' OR t.session_id != ?4) AND (?5 = '' OR t.kind = ?5) AND (?6 = '' OR t.role = ?6)
			AND (?7 = '' OR t.at >= ?7) AND (?8 = '' OR t.at < ?8)
		ORDER BY `+order+` LIMIT ?9`,
		match, q.Project, sess, q.ExcludeSession, q.Kind, q.Role, q.Since, q.Until, limit(q.Limit, 20))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var out []Hit
	for rows.Next() {
		var h Hit
		if err := rows.Scan(&h.SessionID, &h.Seq, &h.At, &h.Role, &h.Kind, &h.Tool, &h.Project, &h.Title, &h.Snippet); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ResolveSession turns a session id or a unique prefix of one into the
// full id.
func (l *Log) ResolveSession(ctx context.Context, id string) (_ string, err error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", errors.New("the session id is empty")
	}
	rows, err := l.db.QueryContext(ctx, `SELECT id FROM sessions WHERE id = ?1 OR id LIKE ?2 ESCAPE '\' LIMIT 3`,
		id, strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(id)+"%")
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var ids []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return "", err
		}
		if s == id {
			return s, nil
		}
		ids = append(ids, s)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	switch len(ids) {
	case 0:
		return "", fmt.Errorf("no session matches %q", id)
	case 1:
		return ids[0], nil
	}
	return "", fmt.Errorf("%q matches more than one session; give more of the id", id)
}

func (l *Log) resolveOptional(ctx context.Context, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	return l.ResolveSession(ctx, id)
}

// Read returns the turns of a session from seq `from` to seq `to`,
// inclusive.
func (l *Log) Read(ctx context.Context, session string, from, to int) (_ Session, _ []Turn, err error) {
	id, err := l.ResolveSession(ctx, session)
	if err != nil {
		return Session{}, nil, err
	}
	var s Session
	if err := l.db.QueryRowContext(ctx, `SELECT id, parent, source, project, cwd, title, started, ended, turns
		FROM sessions WHERE id = ?`, id).
		Scan(&s.ID, &s.Parent, &s.Source, &s.Project, &s.CWD, &s.Title, &s.Started, &s.Ended, &s.Turns); err != nil {
		return Session{}, nil, err
	}
	rows, err := l.db.QueryContext(ctx, `SELECT session_id, seq, at, role, kind, tool, ref, key, text
		FROM turns WHERE session_id = ? AND seq BETWEEN ? AND ? ORDER BY seq`, id, from, to)
	if err != nil {
		return Session{}, nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var out []Turn
	for rows.Next() {
		var t Turn
		if err := rows.Scan(&t.SessionID, &t.Seq, &t.At, &t.Role, &t.Kind, &t.Tool, &t.Ref, &t.Key, &t.Text); err != nil {
			return Session{}, nil, err
		}
		out = append(out, t)
	}
	return s, out, rows.Err()
}

// Result is the output of a SQL query.
type Result struct {
	Columns   []string
	Rows      [][]string
	Truncated bool // more rows existed than the limit
}

var (
	firstWordRe = regexp.MustCompile(`(?i)^\s*(select|with)\b`)
	bannedRe    = regexp.MustCompile(`(?i)\b(attach|detach|pragma|load_extension|vacuum)\b`)
)

// Query runs one read-only SELECT on a read-only handle. Each cell is cut
// to cellChars characters and the result to maxRows rows. The query stops
// after 10 seconds.
func (l *Log) Query(ctx context.Context, query string, maxRows, cellChars int) (_ Result, err error) {
	q := strings.TrimRight(strings.TrimSpace(query), "; \n\t")
	switch {
	case !firstWordRe.MatchString(q):
		return Result{}, errors.New("query: only SELECT or WITH statements are allowed")
	case strings.Contains(q, ";"):
		return Result{}, errors.New("query: send one statement, without ';'")
	case bannedRe.MatchString(q):
		return Result{}, errors.New("query: ATTACH, DETACH, PRAGMA, VACUUM and load_extension are not allowed")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rows, err := l.ro.QueryContext(ctx, q)
	if err != nil {
		return Result{}, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	var res Result
	if res.Columns, err = rows.Columns(); err != nil {
		return Result{}, err
	}
	maxRows = limit(maxRows, 100)
	for rows.Next() {
		if len(res.Rows) == maxRows {
			res.Truncated = true
			break
		}
		vals := make([]sql.NullString, len(res.Columns))
		ptrs := make([]any, len(vals))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return Result{}, err
		}
		row := make([]string, len(vals))
		for i, v := range vals {
			row[i] = Cut(v.String, cellChars)
		}
		res.Rows = append(res.Rows, row)
	}
	return res, rows.Err()
}

// Cut shortens s to n characters and says how much it left out. n <= 0
// means no limit.
func Cut(s string, n int) string {
	r := []rune(s)
	if n <= 0 || len(r) <= n {
		return s
	}
	return string(r[:n]) + fmt.Sprintf(" …[%d more characters]", len(r)-n)
}
