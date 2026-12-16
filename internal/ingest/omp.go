package ingest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/diffsec/bead/internal/eventlog"
)

// TranscriptSet describes the on-disk sessions for one harness.
type TranscriptSet struct{ Root, Name string }

// TranscriptSets resolves the local Claude Code and OMP transcript roots.
func TranscriptSets() ([]TranscriptSet, error) {
	claude, err := ClaudeCodeRoot()
	if err != nil {
		return nil, err
	}
	omp, err := OMPRoot()
	if err != nil {
		return nil, err
	}
	return []TranscriptSet{{claude, "claude-code"}, {omp, "omp"}}, nil
}

// OMPRoot is the session directory of the current OMP agent. OMP_SESSION_DIR
// also supports directories passed to OMP's --session-dir.
func OMPRoot() (string, error) {
	if d := os.Getenv("OMP_SESSION_DIR"); d != "" {
		return filepath.Abs(d)
	}
	if d := os.Getenv("PI_CODING_AGENT_DIR"); d != "" {
		return filepath.Abs(filepath.Join(d, "sessions"))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".omp", "agent", "sessions"), nil
}

// Paths finds session file candidates, including transcripts saved beside a
// parent session's artifacts. OMP artifacts need a header check before use.
func (s TranscriptSet) Paths() ([]string, error) {
	root, err := os.OpenRoot(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	patterns := []string{"*/*.jsonl", "*/*/subagents/*.jsonl"}
	if s.Name == "omp" {
		patterns = []string{"*.jsonl", "*/*.jsonl", "*/*/*.jsonl"}
	}
	var paths []string
	for _, pattern := range patterns {
		matches, err := fs.Glob(root.FS(), pattern)
		if err != nil {
			return nil, err
		}
		for _, path := range matches {
			paths = append(paths, filepath.Join(s.Root, filepath.FromSlash(path)))
		}
	}
	return paths, nil
}

// IsTranscript distinguishes OMP transcripts from nearby JSONL artifacts.
func (s TranscriptSet) IsTranscript(data []byte) bool {
	if s.Name != "omp" {
		return true
	}
	first, rest, ok := bytes.Cut(data, []byte("\n"))
	if !ok {
		return false
	}
	if e := decodeOMP(first); e.Type != "title" {
		return e.Type == "session" && e.ID != ""
	}
	second, _, ok := bytes.Cut(rest, []byte("\n"))
	e := decodeOMP(second)
	return ok && e.Type == "session" && e.ID != ""
}

// All reads both supported harnesses. A failure in one doesn't prevent the
// other from refreshing, and the CLI still reports the error.
func All(ctx context.Context, log *eventlog.Log) (total Report, err error) {
	sets, err := TranscriptSets()
	if err != nil {
		return total, err
	}
	for _, s := range sets {
		paths, e := s.Paths()
		if e == nil {
			parse := readClaudeCode
			if s.Name == "omp" {
				parse = readOMP
			}
			var rep Report
			rep, e = readAll(ctx, log, paths, parse)
			total.Files += rep.Files
			total.ReadFiles += rep.ReadFiles
			total.Added += rep.Added
		}
		err = errors.Join(err, e)
	}
	return total, err
}

type ompEntry struct {
	Type          string          `json:"type"`
	ID            string          `json:"id"`
	Timestamp     string          `json:"timestamp"`
	CWD           string          `json:"cwd"`
	Title         string          `json:"title"`
	Name          string          `json:"name"`
	ParentSession string          `json:"parentSession"`
	Summary       string          `json:"summary"`
	Message       json.RawMessage `json:"message"`
}

func decodeOMP(raw []byte) ompEntry {
	var e ompEntry
	if json.Unmarshal(raw, &e) != nil {
		return ompEntry{}
	}
	return e
}

func readOMP(_ string, f *os.File, start int64) (eventlog.Batch, int64, error) {
	r := bufio.NewReaderSize(f, 64*1024)
	// OMP may rewrite a fixed-width title line in place. Read the preamble
	// on every changed file, regardless of where the messages resume.
	var frontTitle string
	var headEnd int64
	readHeader := func() (ompEntry, error) {
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, io.EOF) || errors.Is(err, bufio.ErrBufferFull) {
			return ompEntry{}, nil
		}
		headEnd += int64(len(raw))
		return decodeOMP(raw), err
	}
	h, err := readHeader()
	if err == nil && h.Type == "title" {
		frontTitle = h.Title
		h, err = readHeader()
	}
	if err != nil || h.Type != "session" || h.ID == "" {
		return eventlog.Batch{}, 0, err // artifact, or header not yet written
	}
	project := ""
	if h.CWD != "" {
		project = filepath.Base(h.CWD)
	}
	s := eventlog.Session{ID: h.ID, Source: "omp", CWD: h.CWD, Project: project, Parent: ompParentID(h.ParentSession), Title: h.Title}
	if start > headEnd {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return eventlog.Batch{}, 0, err
		}
		r.Reset(f)
	} else {
		start = headEnd
	}
	var turns []eventlog.Turn
	offset, err := readLines(r, start, func(raw []byte, _ int64) {
		e := decodeOMP(raw)
		switch e.Type {
		case "title_change":
			s.Title = e.Title
		case "session_info":
			s.Title = e.Name
		case "message", "compaction", "branch_summary":
			if e.ID != "" {
				turns = appendOMPTurns(turns, s.ID, e)
			}
		}
	})
	if frontTitle != "" {
		s.Title = frontTitle
	}
	return eventlog.Batch{Sessions: []eventlog.Session{s}, Turns: turns}, offset, err
}

func ompParentID(parent string) string {
	if !strings.HasSuffix(parent, ".jsonl") {
		return parent
	}
	stem := strings.TrimSuffix(filepath.Base(parent), ".jsonl")
	if i := strings.LastIndexByte(stem, '_'); i >= 0 {
		return stem[i+1:]
	}
	return stem
}

func appendOMPTurns(turns []eventlog.Turn, sessionID string, e ompEntry) []eventlog.Turn {
	add := func(i int, role, kind, tool, ref, text string) {
		text = strings.TrimSpace(stripReminders(text))
		if text != "" {
			turns = append(turns, eventlog.Turn{
				SessionID: sessionID, At: e.Timestamp, Role: role, Kind: kind, Tool: tool, Ref: ref,
				Key: "omp:" + sessionID + ":" + e.ID + ":" + strconv.Itoa(i), Text: eventlog.Cut(text, MaxText),
			})
		}
	}
	if e.Type != "message" {
		add(0, "assistant", "summary", "", "", e.Summary)
		return turns
	}
	var m struct {
		Role       string          `json:"role"`
		Content    json.RawMessage `json:"content"`
		ToolName   string          `json:"toolName"`
		ToolCallID string          `json:"toolCallId"`
	}
	if json.Unmarshal(e.Message, &m) != nil {
		return turns
	}
	switch m.Role {
	case "toolResult":
		add(0, "tool", "tool_result", m.ToolName, m.ToolCallID, resultText(m.Content))
	case "user", "assistant":
		var text string
		if json.Unmarshal(m.Content, &text) == nil {
			add(0, m.Role, "text", "", "", text)
			return turns
		}
		var blocks []struct {
			Type, Text, Thinking, ID, Name string
			Arguments                      json.RawMessage
		}
		if json.Unmarshal(m.Content, &blocks) != nil {
			return turns
		}
		for i, b := range blocks {
			switch b.Type {
			case "text":
				add(i, m.Role, "text", "", "", b.Text)
			case "thinking":
				add(i, m.Role, "thinking", "", "", b.Thinking)
			case "toolCall":
				add(i, m.Role, "tool_use", b.Name, b.ID, compactJSON(b.Arguments))
			}
		}
	}
	return turns
}
