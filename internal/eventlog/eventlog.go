// Package eventlog is the store for bead: an append-only log of every
// turn of every agent session, in SQLite with an FTS5 index.
//
// bead does not extract facts, summarise or score. It keeps the turns
// verbatim and gives the model read-only tools to search them, so the
// model decides at query time what is relevant. The only change to a
// stored turn is deletion through Forget.
package eventlog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, no cgo
)

// Log is an open event log.
type Log struct {
	db   *sql.DB // read-write, one connection
	ro   *sql.DB // read-only, for model-written SQL
	path string
}

// Schema is the part of the database that the query tool documents.
const Schema = `sessions(id TEXT PRIMARY KEY, parent TEXT, source TEXT, project TEXT, cwd TEXT,
         title TEXT, started TEXT, ended TEXT, turns INTEGER)
turns(rowid INTEGER, session_id TEXT, seq INTEGER, at TEXT, role TEXT, kind TEXT,
      tool TEXT, text TEXT)
turns_fts(text)  -- FTS5 over turns.text; turns_fts.rowid = turns.rowid`

var schema = []string{
	`PRAGMA journal_mode=WAL`,
	`PRAGMA busy_timeout=10000`,
	// In WAL mode NORMAL loses at most the last commits on power loss, and
	// a re-read of the transcripts restores them.
	`PRAGMA synchronous=NORMAL`,
	`PRAGMA cache_size=-65536`,
	// Overwrite freed pages with zeros so forgotten text does not stay in
	// the database file.
	`PRAGMA secure_delete=ON`,
	`CREATE TABLE IF NOT EXISTS sessions (
		id      TEXT PRIMARY KEY,
		parent  TEXT NOT NULL DEFAULT '',
		source  TEXT NOT NULL,
		project TEXT NOT NULL DEFAULT '',
		cwd     TEXT NOT NULL DEFAULT '',
		title   TEXT NOT NULL DEFAULT '',
		started TEXT NOT NULL DEFAULT '',
		ended   TEXT NOT NULL DEFAULT '',
		turns   INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS sessions_project ON sessions(project, started)`,
	`CREATE TABLE IF NOT EXISTS turns (
		session_id TEXT NOT NULL,
		seq        INTEGER NOT NULL,
		at         TEXT NOT NULL,
		role       TEXT NOT NULL,
		kind       TEXT NOT NULL,
		tool       TEXT NOT NULL DEFAULT '',
		ref        TEXT NOT NULL DEFAULT '',
		key        TEXT NOT NULL UNIQUE,
		text       TEXT NOT NULL,
		UNIQUE (session_id, seq)
	)`,
	// A partial index (WHERE ref != '') is not used for "ref = ?", and the
	// lookup of a tool name per tool result then scans the table.
	`CREATE INDEX IF NOT EXISTS turns_ref ON turns(ref)`,
	`CREATE VIRTUAL TABLE IF NOT EXISTS turns_fts USING fts5(
		text, content='turns', content_rowid='rowid', tokenize='porter unicode61'
	)`,
	// Remove deleted rows from the FTS5 segments at once, not at the next
	// merge.
	`INSERT INTO turns_fts (turns_fts, rank) VALUES ('secure-delete', 1)`,
	`CREATE TRIGGER IF NOT EXISTS turns_ai AFTER INSERT ON turns BEGIN
		INSERT INTO turns_fts (rowid, text) VALUES (new.rowid, new.text);
	END`,
	`CREATE TRIGGER IF NOT EXISTS turns_ad AFTER DELETE ON turns BEGIN
		INSERT INTO turns_fts (turns_fts, rowid, text) VALUES ('delete', old.rowid, old.text);
	END`,
	// sources records how far each transcript file was read.
	`CREATE TABLE IF NOT EXISTS sources (
		path   TEXT PRIMARY KEY,
		offset INTEGER NOT NULL,
		size   INTEGER NOT NULL,
		mtime  INTEGER NOT NULL
	)`,
	// Separate from sources so existing logs can pick up checkpoints in place.
	`CREATE TABLE IF NOT EXISTS source_anchors (
		path   TEXT PRIMARY KEY,
		anchor TEXT NOT NULL
	)`,
	// forgotten holds the keys of deleted turns, so a re-read of the
	// transcript does not bring them back. It holds no text.
	`CREATE TABLE IF NOT EXISTS forgotten (key TEXT PRIMARY KEY)`,
}

// Open opens or creates the log at path.
func Open(path string) (*Log, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			return nil, errors.Join(fmt.Errorf("eventlog: %s: %w", strings.Fields(stmt)[0], err), db.Close())
		}
	}
	// The read-only handle refuses writes twice: the file is opened
	// read-only, and query_only rejects any statement that writes.
	ro, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+
		"?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)")
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return &Log{db: db, ro: ro, path: path}, nil
}

// Close closes both handles.
func (l *Log) Close() error { return errors.Join(l.ro.Close(), l.db.Close()) }

// Path is the database file.
func (l *Log) Path() string { return l.path }

// rollback ends a transaction that did not commit.
func rollback(tx *sql.Tx, err *error) {
	if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
		*err = errors.Join(*err, rbErr)
	}
}

// Session describes one agent session.
type Session struct {
	ID, Parent, Source, Project, CWD, Title string
	Started, Ended                          string
	Turns                                   int
}

// Turn is one event: a message, a tool call or a tool result.
type Turn struct {
	SessionID string
	Seq       int
	At        string // RFC 3339
	Role      string // user | assistant | tool
	Kind      string // text | thinking | tool_use | tool_result | summary
	Tool      string // tool name for tool_use and tool_result
	Ref       string // tool_use id, which links a result to its call
	Key       string // stable source id, unique across the log
	Text      string
}

// Stats counts what the log holds.
type Stats struct{ Sessions, Turns int }

// Stats returns the counts.
func (l *Log) Stats(ctx context.Context) (s Stats, err error) {
	err = l.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM turns)`).
		Scan(&s.Sessions, &s.Turns)
	return s, err
}
