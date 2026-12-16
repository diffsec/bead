package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/diffsec/bead/internal/eventlog"
)

type tool struct {
	description string
	schema      map[string]any
	call        func(context.Context, json.RawMessage) (string, error)
}

// New returns a server over the log. project names the current project
// in the instructions. refresh, if set, runs before each tool call.
func New(log *eventlog.Log, project string, refresh Refresher) *Server {
	s := &Server{tools: map[string]tool{}, project: project, refresh: refresh}
	s.add("sessions_list", tool{
		description: "List past sessions, newest first, with id, project, title, start and end time, and turn count.",
		schema: obj(nil, map[string]any{
			"project": str("Only this project (the base name of the working directory)."),
			"since":   str("Only sessions active on or after this date, e.g. 2026-11-01."),
			"until":   str("Only sessions that started before this date."),
			"limit":   integer("At most this many sessions. Default 50."),
		}),
		call: func(ctx context.Context, raw json.RawMessage) (string, error) {
			a, err := decode[eventlog.SessionFilter](raw)
			if err != nil {
				return "", err
			}
			ss, err := log.Sessions(ctx, a)
			if err != nil {
				return "", err
			}
			if len(ss) == 0 {
				return "No sessions match.", nil
			}
			var b strings.Builder
			for _, x := range ss {
				fmt.Fprintf(&b, "%s  %s  %s → %s  %d turns  %q", x.ID, x.Project, x.Started, x.Ended, x.Turns, x.Title)
				if x.Parent != "" {
					fmt.Fprintf(&b, "  subagent of %s", x.Parent)
				}
				b.WriteByte('\n')
			}
			return b.String(), nil
		},
	})
	s.add("sessions_search", tool{
		description: "Full-text search (SQLite FTS5, Porter stemming) over every turn of every session. " +
			"Returns ranked snippets with the session id and turn seq; read the context with sessions_read. " +
			"Query syntax: words match any form (port matches ports); \"exact phrase\"; AND, OR, NOT; prefix*. " +
			"Plain words are joined with AND. If a search finds nothing, try fewer words or OR.",
		schema: obj([]string{"query"}, map[string]any{
			"query":           str("FTS5 query."),
			"project":         str("Only this project."),
			"session":         str("Only this session (id or unique prefix)."),
			"exclude_session": str("Leave out this session, for example the current one."),
			"kind":            enum("Only this kind of turn.", "text", "thinking", "tool_use", "tool_result", "summary"),
			"role":            enum("Only this role.", "user", "assistant", "tool"),
			"since":           str("Only turns at or after this date or time."),
			"until":           str("Only turns before this date or time."),
			"recent":          map[string]any{"type": "boolean", "description": "Order newest first instead of by relevance."},
			"limit":           integer("At most this many hits. Default 20."),
		}),
		call: func(ctx context.Context, raw json.RawMessage) (string, error) {
			a, err := decode[struct {
				Query, Project, Session, Kind, Role, Since, Until string
				ExcludeSession                                    string `json:"exclude_session"`
				Recent                                            bool
				Limit                                             int
			}](raw)
			if err != nil {
				return "", err
			}
			hits, err := log.Search(ctx, eventlog.SearchQuery{
				Text: a.Query, Project: a.Project, Session: a.Session, ExcludeSession: a.ExcludeSession,
				Kind: a.Kind, Role: a.Role, Since: a.Since, Until: a.Until, Recent: a.Recent, Limit: a.Limit,
			})
			if err != nil {
				return "", err
			}
			if len(hits) == 0 {
				return "No turns match. Try fewer words, OR between words, or a prefix such as deploy*.", nil
			}
			var b strings.Builder
			for _, h := range hits {
				kind := h.Kind
				if h.Tool != "" {
					kind += " " + h.Tool
				}
				fmt.Fprintf(&b, "%s #%d  %s  %s  %s %s  %q\n    %s\n", h.SessionID, h.Seq, h.At, h.Project, h.Role, kind,
					h.Title, strings.Join(strings.Fields(h.Snippet), " "))
			}
			return b.String(), nil
		},
	})
	s.add("sessions_read", tool{
		description: "Read turns of one session verbatim, from seq `from` to seq `to`. " +
			"Give `around` instead to read 5 turns either side of a search hit.",
		schema: obj([]string{"session"}, map[string]any{
			"session":   str("Session id or unique prefix."),
			"from":      integer("First turn seq. Default 1."),
			"to":        integer("Last turn seq. Default from + 20."),
			"around":    integer("Read from around-5 to around+5."),
			"max_chars": integer("Cut each turn to this many characters. Default 4000; 0 for no limit."),
		}),
		call: func(ctx context.Context, raw json.RawMessage) (string, error) {
			a, err := decode[struct {
				Session          string
				From, To, Around int
				MaxChars         *int `json:"max_chars"`
			}](raw)
			if err != nil {
				return "", err
			}
			if a.Around > 0 {
				a.From, a.To = max(a.Around-5, 1), a.Around+5
			}
			a.From = max(a.From, 1)
			if a.To < a.From {
				a.To = a.From + 20
			}
			chars := 4000
			if a.MaxChars != nil {
				chars = *a.MaxChars
			}
			sess, turns, err := log.Read(ctx, a.Session, a.From, a.To)
			if err != nil {
				return "", err
			}
			var b strings.Builder
			fmt.Fprintf(&b, "session %s  project %s  %q  %d turns  cwd %s\n", sess.ID, sess.Project, sess.Title, sess.Turns, sess.CWD)
			if len(turns) == 0 {
				fmt.Fprintf(&b, "No turns in %d..%d.\n", a.From, a.To)
			}
			for _, t := range turns {
				kind := t.Kind
				if t.Tool != "" {
					kind += " " + t.Tool
				}
				fmt.Fprintf(&b, "\n#%d %s %s %s\n%s\n", t.Seq, t.At, t.Role, kind, eventlog.Cut(t.Text, chars))
			}
			return b.String(), nil
		},
	})
	s.add("sessions_query", tool{
		description: "Run one read-only SQLite SELECT over the log. Tables:\n" + eventlog.Schema +
			"\nTimes are RFC 3339 text. Full-text search: ... FROM turns_fts JOIN turns t ON t.rowid = turns_fts.rowid " +
			"WHERE turns_fts MATCH 'word'. Results: at most `limit` rows (default 100), each cell cut to 500 characters.",
		schema: obj([]string{"sql"}, map[string]any{
			"sql":   str("One SELECT or WITH statement."),
			"limit": integer("At most this many rows. Default 100."),
		}),
		call: func(ctx context.Context, raw json.RawMessage) (string, error) {
			a, err := decode[struct {
				SQL   string `json:"sql"`
				Limit int
			}](raw)
			if err != nil {
				return "", err
			}
			res, err := log.Query(ctx, a.SQL, a.Limit, 500)
			if err != nil {
				return "", err
			}
			var b strings.Builder
			b.WriteString(strings.Join(res.Columns, "\t"))
			for _, r := range res.Rows {
				b.WriteByte('\n')
				for i, c := range r {
					if i > 0 {
						b.WriteByte('\t')
					}
					b.WriteString(strings.ReplaceAll(c, "\n", "\\n"))
				}
			}
			fmt.Fprintf(&b, "\n(%d rows", len(res.Rows))
			if res.Truncated {
				b.WriteString("; more rows exist, raise limit or narrow the query")
			}
			b.WriteString(")")
			return b.String(), nil
		},
	})
	return s
}

func (s *Server) add(name string, t tool) {
	s.tools[name] = t
	s.order = append(s.order, name)
}

func obj(required []string, props map[string]any) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func integer(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func enum(desc string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": vals}
}

// decode reads tool arguments. encoding/json matches a field name without
// regard to case, and a json tag gives the snake-case names.
func decode[T any](raw json.RawMessage) (T, error) {
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, fmt.Errorf("invalid arguments: %w", err)
	}
	return v, nil
}
