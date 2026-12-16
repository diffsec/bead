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

func TestForgetArchivesRedactedTranscripts(t *testing.T) {
	ctx := context.Background()
	cc, bh := t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", cc)
	t.Setenv("BEAD_HOME", bh)
	t.Setenv("OMP_SESSION_DIR", t.TempDir())
	line := func(uuid, text string) string {
		return `{"type":"user","uuid":"` + uuid + `","sessionId":"s1","timestamp":"2026-11-01T10:00:00Z","cwd":"/code/demo","message":{"role":"user","content":"` + text + `"}}` + "\n"
	}
	old := filepath.Join(cc, "projects", "-code-demo", "s1.jsonl")
	active := filepath.Join(cc, "projects", "-code-demo", "s2.jsonl")
	for path, text := range map[string]string{
		old:    line("u1", `token is \"SK-LIVE-9\" ok`) + line("u2", "unrelated"),
		active: line("u3", "sk-live-9 again"),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(ctx, []string{"ingest"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run(ctx, []string{"forget", "sk-live-9"}, strings.NewReader("y\n"), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("the old transcript was not moved: %v\n%s", err, out.String())
	}
	data, err := os.ReadFile(filepath.Join(bh, "archive", "claude-code", "-code-demo", "s1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.ToLower(data), []byte("sk-live-9")) || !bytes.Contains(data, []byte(`token is \"[forgotten]\" ok`)) ||
		!bytes.Contains(data, []byte("unrelated")) {
		t.Errorf("archive = %s", data)
	}
	if _, err := os.Stat(active); err != nil {
		t.Errorf("a transcript written in the last minutes was moved: %v", err)
	}
	if !strings.Contains(out.String(), "were not moved") {
		t.Errorf("output does not report the active transcript:\n%s", out.String())
	}
	out.Reset()
	if err := run(ctx, []string{"search", "unrelated"}, nil, &out); err != nil || !strings.Contains(out.String(), "s1 #") {
		t.Errorf("the rest of the session is gone from the log: %v %s", err, out.String())
	}
}

func TestNeedleMatchesJSONEscapes(t *testing.T) {
	re := needleRe("say \"hi\"\nnow")
	if !re.MatchString(`{"text":"SAY \"hi\"\nnow"}`) {
		t.Error("the JSON-escaped form does not match")
	}
}
