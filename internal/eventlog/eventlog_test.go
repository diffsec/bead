package eventlog

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func openTest(t *testing.T) *Log {
	t.Helper()
	l, err := Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func seed(t *testing.T, l *Log) {
	t.Helper()
	_, err := l.Apply(context.Background(), Batch{
		Source:   Source{Path: "/x.jsonl", Offset: 10, Size: 10, MTime: 1},
		Sessions: []Session{{ID: "abc123", Source: "test", Project: "demo", Title: "port fix"}},
		Turns: []Turn{
			{SessionID: "abc123", At: "2026-11-01T10:00:00Z", Role: "user", Kind: "text", Key: "k1", Text: "the database listens on port 5434"},
			{SessionID: "abc123", At: "2026-11-01T10:00:01Z", Role: "assistant", Kind: "tool_use", Tool: "Bash", Ref: "t1", Key: "k2", Text: `{"command":"psql -p 5434"}`},
			{SessionID: "abc123", At: "2026-11-01T10:00:02Z", Role: "user", Kind: "tool_result", Ref: "t1", Key: "k3", Text: "connected"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestApplyIsIdempotentAndLinksTools(t *testing.T) {
	ctx := context.Background()
	l := openTest(t)
	seed(t, l)
	seed(t, l)
	st, err := l.Stats(ctx)
	if err != nil || st.Turns != 3 || st.Sessions != 1 {
		t.Fatalf("stats %+v, %v; want 1 session and 3 turns after two applies", st, err)
	}
	_, turns, err := l.Read(ctx, "abc", 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if turns[2].Tool != "Bash" {
		t.Errorf("tool result tool = %q, want Bash from its tool_use", turns[2].Tool)
	}
}

func TestSearch(t *testing.T) {
	ctx := context.Background()
	l := openTest(t)
	seed(t, l)
	for _, q := range []string{"ports", "database AND 5434", "port: 5434", `"listens on"`} {
		hits, err := l.Search(ctx, SearchQuery{Text: q})
		if err != nil || len(hits) == 0 {
			t.Errorf("search %q = %d hits, %v", q, len(hits), err)
		}
	}
	hits, err := l.Search(ctx, SearchQuery{Text: "5434", Kind: "tool_use"})
	if err != nil || len(hits) != 1 || hits[0].Seq != 2 {
		t.Errorf("kind filter = %+v, %v", hits, err)
	}
	if hits, _ := l.Search(ctx, SearchQuery{Text: "5434", Project: "other"}); len(hits) != 0 {
		t.Errorf("project filter returned %d hits", len(hits))
	}
}

func TestQueryIsReadOnly(t *testing.T) {
	ctx := context.Background()
	l := openTest(t)
	seed(t, l)
	res, err := l.Query(ctx, "SELECT kind, count(*) FROM turns GROUP BY kind ORDER BY kind", 10, 0)
	if err != nil || len(res.Rows) != 3 {
		t.Fatalf("query = %+v, %v", res, err)
	}
	for _, q := range []string{
		"DELETE FROM turns",
		"SELECT 1; DELETE FROM turns",
		"WITH x AS (SELECT 1) DELETE FROM turns",
		"WITH x AS (SELECT 1) INSERT INTO forgotten SELECT 'k' FROM x",
	} {
		if _, err := l.Query(ctx, q, 10, 0); err == nil {
			t.Errorf("query %q succeeded; want it refused", q)
		}
	}
	if st, _ := l.Stats(ctx); st.Turns != 3 {
		t.Fatalf("turns = %d after refused writes, want 3", st.Turns)
	}
	res, err = l.Query(ctx, "SELECT text FROM turns WHERE key = 'k1'", 10, 5)
	if err != nil || !strings.HasPrefix(res.Rows[0][0], "the d …[") {
		t.Errorf("cell cut = %q, %v", res.Rows, err)
	}
}

func TestForgetClearsTitlesAndIndex(t *testing.T) {
	ctx := context.Background()
	l := openTest(t)
	seed(t, l)
	n, err := l.Forget(ctx, "PORT")
	if err != nil || n != 1 {
		t.Fatalf("forget = %d, %v; want 1 (matching ignores case)", n, err)
	}
	ss, err := l.Sessions(ctx, SessionFilter{})
	if err != nil || len(ss) != 1 || ss[0].Title != "" || ss[0].Turns != 2 {
		t.Fatalf("sessions = %+v, %v", ss, err)
	}
	if hits, _ := l.Search(ctx, SearchQuery{Text: "listens"}); len(hits) != 0 {
		t.Errorf("FTS still finds the forgotten turn")
	}
	seed(t, l)
	if st, _ := l.Stats(ctx); st.Turns != 2 {
		t.Errorf("turns = %d after re-apply, want 2: a forgotten key came back", st.Turns)
	}
}
