package ingest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diffsec/bead/internal/eventlog"
)

const mainLines = `{"type":"ai-title","aiTitle":"Fix the db port","sessionId":"s1"}
{"type":"user","uuid":"u1","sessionId":"s1","timestamp":"2026-11-01T10:00:00Z","cwd":"/code/demo","message":{"role":"user","content":"psql refuses to connect<system-reminder>CLAUDE.md text that repeats</system-reminder>"}}
{"type":"user","uuid":"m1","isMeta":true,"sessionId":"s1","timestamp":"2026-11-01T10:00:01Z","message":{"role":"user","content":"meta caveat"}}
{"type":"assistant","uuid":"a1","sessionId":"s1","timestamp":"2026-11-01T10:00:02Z","message":{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"x"},{"type":"text","text":"I will check the port."},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"grep port .env"}}]}}
{"type":"user","uuid":"r1","sessionId":"s1","timestamp":"2026-11-01T10:00:03Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"DB_PORT=5434"}]}]}}
{"type":"api-request-blob","uuid":"b1","message":{"role":"user","content":"duplicate of the request"}}
`

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func setup(t *testing.T) (*eventlog.Log, string) {
	t.Helper()
	log, err := eventlog.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log, t.TempDir()
}

func TestClaudeCodeTranscript(t *testing.T) {
	ctx := context.Background()
	log, root := setup(t)
	main := filepath.Join(root, "-code-demo", "s1.jsonl")
	write(t, main, mainLines+`{"type":"assistant","uuid":"a2","sessionId":"s1","timestamp":"2026-11-01T10:00:04Z","message":{"role":"assistant","content":[{"type":"text","text":"half a li`)
	write(t, filepath.Join(root, "-code-demo", "s1", "subagents", "agent-x.jsonl"),
		`{"type":"user","uuid":"su1","sessionId":"s1","timestamp":"2026-11-01T10:01:00Z","cwd":"/code/demo","message":{"role":"user","content":"find the migration files"}}
`)

	rep, err := ClaudeCode(ctx, log, root)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Files != 2 || rep.Added != 5 {
		t.Fatalf("report %+v, want 2 files and 5 turns", rep)
	}
	sess, turns, err := log.Read(ctx, "s1", 1, 100)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Title != "Fix the db port" || sess.Project != "demo" || sess.Turns != 4 {
		t.Fatalf("session %+v", sess)
	}
	want := []struct{ role, kind, tool, text string }{
		{"user", "text", "", "psql refuses to connect"},
		{"assistant", "text", "", "I will check the port."},
		{"assistant", "tool_use", "Bash", `{"command":"grep port .env"}`},
		{"user", "tool_result", "Bash", "DB_PORT=5434"},
	}
	if len(turns) != len(want) {
		t.Fatalf("got %d turns, want %d: %+v", len(turns), len(want), turns)
	}
	for i, w := range want {
		g := turns[i]
		if g.Seq != i+1 || g.Role != w.role || g.Kind != w.kind || g.Tool != w.tool || g.Text != w.text {
			t.Errorf("turn %d = %+v, want %+v", i, g, w)
		}
	}
	sub, _, err := log.Read(ctx, "agent-x", 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if sub.Parent != "s1" {
		t.Errorf("subagent parent %q, want s1", sub.Parent)
	}

	// The half line is finished later; a second run reads only that.
	appendTo(t, main, `ne"}]}}
`)
	rep, err = ClaudeCode(ctx, log, root)
	if err != nil {
		t.Fatal(err)
	}
	if rep.ReadFiles != 1 || rep.Added != 1 {
		t.Fatalf("second run %+v, want 1 file read and 1 turn added", rep)
	}
	_, turns, err = log.Read(ctx, "s1", 5, 5)
	if err != nil || len(turns) != 1 || turns[0].Text != "half a line" {
		t.Fatalf("turn 5 = %+v, %v", turns, err)
	}
}

func TestForgetSurvivesReread(t *testing.T) {
	ctx := context.Background()
	log, root := setup(t)
	main := filepath.Join(root, "-code-demo", "s1.jsonl")
	write(t, main, mainLines)
	if _, err := ClaudeCode(ctx, log, root); err != nil {
		t.Fatal(err)
	}
	n, err := log.Forget(ctx, "db_port=5434")
	if err != nil || n != 1 {
		t.Fatalf("forget = %d, %v; want 1 turn", n, err)
	}
	if hits, err := log.Search(ctx, eventlog.SearchQuery{Text: "5434"}); err != nil || len(hits) != 0 {
		t.Fatalf("search after forget = %+v, %v", hits, err)
	}
	// The file is rewritten shorter, so bead reads it from the start, and
	// then it grows back to the full text.
	for _, text := range []string{mainLines[:len(mainLines)/2] + "\n", mainLines} {
		write(t, main, text)
		if _, err := ClaudeCode(ctx, log, root); err != nil {
			t.Fatal(err)
		}
	}
	if hits, err := log.Search(ctx, eventlog.SearchQuery{Text: "5434"}); err != nil || len(hits) != 0 {
		t.Fatalf("a re-read brought the forgotten turn back: %+v, %v", hits, err)
	}
	_, turns, err := log.Read(ctx, "s1", 1, 100)
	if err != nil || len(turns) != 3 {
		t.Fatalf("after re-read: %d turns, %v; want the 3 that were not forgotten", len(turns), err)
	}
}

func TestMaxText(t *testing.T) {
	ctx := context.Background()
	log, root := setup(t)
	big := strings.Repeat("x", MaxText+10)
	write(t, filepath.Join(root, "p", "s2.jsonl"),
		`{"type":"user","uuid":"u","sessionId":"s2","timestamp":"2026-11-01T10:00:00Z","message":{"role":"user","content":"`+big+`"}}
`)
	if _, err := ClaudeCode(ctx, log, root); err != nil {
		t.Fatal(err)
	}
	_, turns, err := log.Read(ctx, "s2", 1, 1)
	if err != nil || len(turns) != 1 || !strings.HasSuffix(turns[0].Text, "…[10 more characters]") {
		t.Fatalf("turns %d, %v", len(turns), err)
	}
}
