package ingest

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diffsec/bead/internal/eventlog"
)

func TestOMPTranscript(t *testing.T) {
	ctx := context.Background()
	log, root := setup(t)
	t.Setenv("OMP_SESSION_DIR", root)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	const stem = "2026-12-16T03-07-00-000Z_parent"
	const front = `{"type":"title","title":"Database incident"}` + "\n"
	const header = `{"type":"session","version":3,"id":"parent","cwd":"/code/demo"}` + "\n"
	const events = `{"type":"message","id":"user","timestamp":"2026-12-16T03:07:01Z","message":{"role":"user","content":[{"type":"text","text":"Investigate the database incident<system-reminder>harness-only text</system-reminder>"}]}}
{"type":"message","id":"assistant","timestamp":"2026-12-16T03:07:02Z","message":{"role":"assistant","content":[{"type":"thinking","thinking":"Need to inspect logs"},{"type":"toolCall","id":"call1","name":"read","arguments":{"path":"server.log"}}]}}
{"type":"message","id":"result","timestamp":"2026-12-16T03:07:03Z","message":{"role":"toolResult","toolCallId":"call1","toolName":"read","content":[{"type":"text","text":"connection refused"},{"type":"image","data":"not indexed"}]}}
{"type":"compaction","id":"compact","timestamp":"2026-12-16T03:07:04Z","summary":"Database log checked"}
{"type":"message","id":"dev","message":{"role":"developer","content":"harness-only text"}}
`
	const partial = `{"type":"message","id":"last","timestamp":"2026-12-16T03:07:05Z","message":{"role":"assistant","content":"partial`
	const end = ` line"}}` + "\n"
	main := filepath.Join(root, "--code-demo--", stem+".jsonl")
	write(t, main, front+header+events+partial)
	write(t, filepath.Join(filepath.Dir(main), stem, "Worker.jsonl"),
		`{"type":"session","id":"child","cwd":"/code/demo","parentSession":"/sessions/`+stem+`.jsonl"}`+"\n"+
			`{"type":"message","id":"user","message":{"role":"user","content":"Child turn"}}`+"\n")
	write(t, filepath.Join(filepath.Dir(main), stem, "changes.jsonl"), `{"type":"message","id":"noise","message":{"role":"user","content":"artifact-only text"}}`+"\n")

	rep, err := All(ctx, log)
	if err != nil || rep.Added != 6 {
		t.Fatalf("first import = %+v, %v", rep, err)
	}
	child, _, err := log.Read(ctx, "child", 1, 10)
	if err != nil || child.Parent != "parent" {
		t.Fatalf("child = %+v, %v", child, err)
	}
	s, ts, err := log.Read(ctx, "parent", 1, 20)
	if err != nil || s.Source != "omp" || s.Title != "Database incident" || s.Project != "demo" || len(ts) != 5 {
		t.Fatalf("parent = %+v, %+v, %v", s, ts, err)
	}
	want := []struct{ role, kind, tool, ref, text string }{
		{"user", "text", "", "", "Investigate the database incident"},
		{"assistant", "thinking", "", "", "Need to inspect logs"},
		{"assistant", "tool_use", "read", "call1", `{"path":"server.log"}`},
		{"tool", "tool_result", "read", "call1", "connection refused\n[image]"},
		{"assistant", "summary", "", "", "Database log checked"},
	}
	for i, w := range want {
		if g := ts[i]; g.Role != w.role || g.Kind != w.kind || g.Tool != w.tool || g.Ref != w.ref || g.Text != w.text {
			t.Errorf("turn %d = %+v, want %+v", i, g, w)
		}
	}
	appendTo(t, main, end)
	rep, err = All(ctx, log)
	if err != nil || rep.Added != 1 || rep.ReadFiles != 1 {
		t.Fatalf("append import = %+v, %v", rep, err)
	}
	_, ts, err = log.Read(ctx, "parent", 6, 6)
	if err != nil || len(ts) != 1 || ts[0].Text != "partial line" {
		t.Fatalf("completed turn = %+v, %v", ts, err)
	}

	// A rewritten file can already be larger than the old checkpoint. It
	// must add the new event, retain old keys, and pick up OMP's front title.
	write(t, main, strings.Replace(front, "Database incident", "Incident resolved", 1)+header+
		`{"type":"message","id":"new","timestamp":"2026-12-16T03:07:06Z","message":{"role":"user","content":"listen address fixed"}}`+"\n"+events+partial+end)
	rep, err = All(ctx, log)
	if err != nil || rep.Added != 1 {
		t.Fatalf("rewrite import = %+v, %v", rep, err)
	}
	s, ts, err = log.Read(ctx, "parent", 7, 7)
	if err != nil || s.Title != "Incident resolved" || len(ts) != 1 || ts[0].Text != "listen address fixed" {
		t.Fatalf("rewritten session = %+v, %+v, %v", s, ts, err)
	}
	for _, q := range []string{"artifact-only", "harness-only"} {
		if hits, err := log.Search(ctx, eventlog.SearchQuery{Text: q}); err != nil || len(hits) != 0 {
			t.Errorf("unexpected %s hits = %+v, %v", q, hits, err)
		}
	}
}
