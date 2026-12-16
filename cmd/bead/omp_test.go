package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestForgetOMPTranscripts(t *testing.T) {
	ctx := context.Background()
	root, bh := t.TempDir(), t.TempDir()
	t.Setenv("OMP_SESSION_DIR", root)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	t.Setenv("BEAD_HOME", bh)
	const title = `{"type":"title","title":"auditkey"}` + "\n"
	const header = `{"type":"session","id":"active","cwd":"/code/demo"}` + "\n"
	const event = `{"type":"message","id":"e1","timestamp":"2026-12-16T03:07:01Z","message":{"role":"user","content":"auditkey"}}` + "\n"
	const artifact = `{"key":"auditkey"}` + "\n"
	old := filepath.Join(root, "--demo--", "old.jsonl")
	active := filepath.Join(root, "--demo--", "active.jsonl")
	changes := filepath.Join(root, "--demo--", "old", "changes.jsonl")
	for path, data := range map[string]string{
		old:     strings.Replace(header, `"active"`, `"old"`, 1) + event,
		active:  title + header + event,
		changes: artifact,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if path != active {
			past := time.Now().Add(-time.Hour)
			if err := os.Chtimes(path, past, past); err != nil {
				t.Fatal(err)
			}
		}
	}
	var out bytes.Buffer
	if err := run(ctx, []string{"forget", "--yes", "auditkey"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("old transcript was not moved: %v\n%s", err, out.String())
	}
	data, err := os.ReadFile(filepath.Join(bh, "archive", "omp", "--demo--", "old.jsonl"))
	if err != nil || !bytes.Contains(data, []byte("[forgotten]")) || bytes.Contains(data, []byte("auditkey")) {
		t.Fatalf("redacted archive = %s, %v", data, err)
	}
	if data, err := os.ReadFile(changes); err != nil || string(data) != artifact {
		t.Fatalf("unrelated artifact was changed: %s, %v", data, err)
	}
	if _, err := os.Stat(active); err != nil {
		t.Fatalf("active transcript was moved: %v", err)
	}
	// Force a replay of the active file after its layout changes. Neither
	// the old event nor its title should come back, but new text is indexed.
	if err := os.WriteFile(active, []byte(title+header+`{"type":"message","id":"e2","timestamp":"2026-12-16T03:07:02Z","message":{"role":"user","content":"new event"}}`+"\n"+event), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"ingest"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(ctx, []string{"read", "active"}, nil, &out); err != nil || strings.Contains(out.String(), "auditkey") || !strings.Contains(out.String(), "new event") {
		t.Fatalf("active transcript after replay = %s, %v", out.String(), err)
	}
}
