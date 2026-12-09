// Package ingest reads agent transcripts into the event log.
//
// Claude Code writes every session as JSON Lines under
// ~/.claude/projects/<project>/<session>.jsonl, and every subagent under
// <session>/subagents/agent-<id>.jsonl. Each read starts at the byte
// offset where the last read stopped, so a re-run reads only new lines.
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
	"regexp"
	"strconv"
	"strings"

	"github.com/diffsec/bead/internal/eventlog"
)

// MaxText is the most characters one event keeps. A longer tool result,
// such as a full file dump, is cut, and the cut says how much it left out.
const MaxText = 100_000

// Report counts what one run did.
type Report struct {
	Files, ReadFiles, Added int
}

// ClaudeCodeRoot is the transcript directory: $CLAUDE_CONFIG_DIR/projects,
// or ~/.claude/projects.
func ClaudeCodeRoot() (string, error) {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "projects"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".claude", "projects"), nil
}

// ClaudeCode reads every transcript under root into the log.
func ClaudeCode(ctx context.Context, log *eventlog.Log, root string) (Report, error) {
	var files []string
	for _, pattern := range []string{"*/*.jsonl", "*/*/subagents/*.jsonl"} {
		m, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return Report{}, err
		}
		files = append(files, m...)
	}
	rep := Report{Files: len(files)}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		n, read, err := readFile(ctx, log, f)
		if err != nil {
			return rep, err
		}
		if read {
			rep.ReadFiles++
		}
		rep.Added += n
	}
	return rep, nil
}

func readFile(ctx context.Context, log *eventlog.Log, path string) (added int, read bool, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil // removed since the glob
	}
	if err != nil {
		return 0, false, err
	}
	src, ok, err := log.Source(ctx, path)
	if err != nil {
		return 0, false, err
	}
	if ok && src.Size == info.Size() && src.MTime == info.ModTime().UnixNano() {
		return 0, false, nil
	}
	start := src.Offset
	if info.Size() < start {
		start = 0 // the file was rewritten; keys skip what is already stored
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return 0, false, err
	}
	p := newParser(path)
	consumed, err := p.read(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return 0, false, err
	}
	b := p.batch()
	b.Source = eventlog.Source{Path: path, Offset: start + consumed, Size: info.Size(), MTime: info.ModTime().UnixNano()}
	n, err := log.Apply(ctx, b)
	return n, true, err
}

type parser struct {
	path     string
	session  eventlog.Session
	turns    []eventlog.Turn
	subagent bool
}

func newParser(path string) *parser {
	id := strings.TrimSuffix(filepath.Base(path), ".jsonl")
	return &parser{
		path:     path,
		session:  eventlog.Session{ID: id, Source: "claude-code"},
		subagent: filepath.Base(filepath.Dir(path)) == "subagents",
	}
}

// read parses complete lines and returns how many bytes they took. A last
// line without a newline is still being written, so it waits for the next
// run.
func (p *parser) read(r *bufio.Reader) (int64, error) {
	var consumed int64
	for {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return consumed, nil
		}
		if err != nil {
			return consumed, err
		}
		p.line(line, consumed)
		consumed += int64(len(line))
	}
}

func (p *parser) batch() eventlog.Batch {
	return eventlog.Batch{Sessions: []eventlog.Session{p.session}, Turns: p.turns}
}

type line struct {
	Type        string          `json:"type"`
	UUID        string          `json:"uuid"`
	SessionID   string          `json:"sessionId"`
	Timestamp   string          `json:"timestamp"`
	CWD         string          `json:"cwd"`
	AITitle     string          `json:"aiTitle"`
	IsMeta      bool            `json:"isMeta"`
	IsCompact   bool            `json:"isCompactSummary"`
	OnlyVisible bool            `json:"isVisibleInTranscriptOnly"`
	Message     json.RawMessage `json:"message"`
}

type message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type block struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
}

func (p *parser) line(raw []byte, offset int64) {
	var l line
	if json.Unmarshal(raw, &l) != nil {
		return // not JSON; Claude Code writes only JSON lines, so skip it
	}
	if l.Type == "ai-title" && l.AITitle != "" {
		p.session.Title = l.AITitle
		return
	}
	if l.Type != "user" && l.Type != "assistant" || len(l.Message) == 0 || l.IsMeta || l.OnlyVisible {
		return
	}
	if p.subagent && p.session.Parent == "" && l.SessionID != "" {
		p.session.Parent = l.SessionID
	}
	if p.session.CWD == "" && l.CWD != "" {
		p.session.CWD = l.CWD
		p.session.Project = filepath.Base(l.CWD)
	}
	var m message
	if json.Unmarshal(l.Message, &m) != nil {
		return
	}
	role := m.Role
	if role == "" {
		role = l.Type
	}
	base := l.UUID
	if base == "" {
		base = p.path + "@" + strconv.FormatInt(offset, 10)
	}
	add := func(i int, kind, tool, ref, text string) {
		text = strings.TrimSpace(stripReminders(text))
		if text == "" {
			return
		}
		if l.IsCompact {
			kind = "summary"
		}
		p.turns = append(p.turns, eventlog.Turn{
			SessionID: p.session.ID, At: l.Timestamp, Role: role, Kind: kind, Tool: tool, Ref: ref,
			Key: base + ":" + strconv.Itoa(i), Text: eventlog.Cut(text, MaxText),
		})
	}
	var s string
	if json.Unmarshal(m.Content, &s) == nil {
		add(0, "text", "", "", s)
		return
	}
	var blocks []block
	if json.Unmarshal(m.Content, &blocks) != nil {
		return
	}
	for i, b := range blocks {
		switch b.Type {
		case "text":
			add(i, "text", "", "", b.Text)
		case "thinking":
			add(i, "thinking", "", "", b.Thinking) // empty when the API redacts it
		case "tool_use":
			add(i, "tool_use", b.Name, b.ID, compactJSON(b.Input))
		case "tool_result":
			add(i, "tool_result", "", b.ToolUseID, resultText(b.Content))
		}
	}
}

func compactJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return string(raw)
	}
	return buf.String()
}

// resultText flattens a tool result, which is a string or a list of
// blocks.
func resultText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []block
	if json.Unmarshal(raw, &blocks) != nil {
		return string(raw)
	}
	var parts []string
	for _, b := range blocks {
		switch b.Type {
		case "text":
			parts = append(parts, b.Text)
		case "image":
			parts = append(parts, "[image]")
		}
	}
	return strings.Join(parts, "\n")
}

// reminderRe matches the reminders that Claude Code adds to user turns and
// tool results. They repeat harness text, such as CLAUDE.md, in every
// session, so they would match most searches.
var reminderRe = regexp.MustCompile(`(?s)<system-reminder>.*?</system-reminder>`)

func stripReminders(s string) string {
	if !strings.Contains(s, "<system-reminder>") {
		return s
	}
	return reminderRe.ReplaceAllString(s, "")
}
