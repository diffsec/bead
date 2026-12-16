package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/diffsec/bead/internal/eventlog"
)

func TestToolsOverStdio(t *testing.T) {
	ctx := context.Background()
	log, err := eventlog.Open(filepath.Join(t.TempDir(), "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	if _, err := log.Apply(ctx, eventlog.Batch{
		Source:   eventlog.Source{Path: "/x"},
		Sessions: []eventlog.Session{{ID: "s-1", Source: "test", Project: "demo"}},
		Turns:    []eventlog.Turn{{SessionID: "s-1", At: "2026-11-01T10:00:00Z", Role: "tool", Kind: "tool_result", Tool: "bash", Key: "k", Text: "deploys go through buildkite"}},
	}); err != nil {
		t.Fatal(err)
	}
	refreshed := 0
	s := New(log, "demo", func(context.Context) error { refreshed++; return nil })
	var in bytes.Buffer
	for i, m := range []map[string]any{
		{"method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}},
		{"method": "tools/list"},
		{"method": "tools/call", "params": map[string]any{"name": "sessions_search", "arguments": map[string]any{"query": "buildkite", "exclude_session": "other", "role": "tool"}}},
		{"method": "tools/call", "params": map[string]any{"name": "sessions_read", "arguments": map[string]any{"session": "s-", "around": 1}}},
		{"method": "tools/call", "params": map[string]any{"name": "sessions_query", "arguments": map[string]any{"sql": "SELECT count(*) AS n FROM turns"}}},
		{"method": "tools/call", "params": map[string]any{"name": "sessions_query", "arguments": map[string]any{"sql": "DELETE FROM turns"}}},
	} {
		m["jsonrpc"], m["id"] = "2.0", i+1
		b, _ := json.Marshal(m)
		in.Write(append(b, '\n'))
	}
	var out bytes.Buffer
	if err := s.Serve(ctx, &in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("got %d responses: %s", len(lines), out.String())
	}
	text := func(i int) (string, bool) {
		var r struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal([]byte(lines[i]), &r); err != nil {
			t.Fatal(err)
		}
		return r.Result.Content[0].Text, r.Result.IsError
	}
	if !strings.Contains(lines[0], `current project is \"demo\"`) {
		t.Errorf("instructions do not name the project: %s", lines[0])
	}
	for _, name := range []string{"sessions_list", "sessions_search", "sessions_read", "sessions_query"} {
		if !strings.Contains(lines[1], `"`+name+`"`) {
			t.Errorf("tools/list lacks %s", name)
		}
	}
	var listing struct {
		Result struct {
			Tools []struct {
				Name        string
				InputSchema struct {
					Properties map[string]struct{ Enum []string }
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(lines[1]), &listing); err != nil {
		t.Fatal(err)
	}
	for _, tool := range listing.Result.Tools {
		if tool.Name == "sessions_search" && !slices.Contains(tool.InputSchema.Properties["role"].Enum, "tool") {
			t.Error("the search schema excludes OMP's tool-result role")
		}
	}
	if got, isErr := text(2); isErr || !strings.Contains(got, "s-1 #1") || !strings.Contains(got, "«buildkite»") {
		t.Errorf("search = %q", got)
	}
	if got, isErr := text(3); isErr || !strings.Contains(got, "deploys go through buildkite") {
		t.Errorf("read = %q", got)
	}
	if got, isErr := text(4); isErr || !strings.HasPrefix(got, "n\n1\n") {
		t.Errorf("query = %q", got)
	}
	if _, isErr := text(5); !isErr {
		t.Errorf("DELETE was not refused")
	}
	if refreshed != 4 {
		t.Errorf("refresh ran %d times, want once per tool call (4)", refreshed)
	}
}
