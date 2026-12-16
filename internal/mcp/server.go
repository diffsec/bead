// Package mcp is a Model Context Protocol server over stdio. It gives the
// model four read-only tools over the event log: list sessions, search
// turns, read a window of turns, and run a SELECT. The model decides what
// to look up. The server injects nothing.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"

	"github.com/diffsec/bead/internal/buildinfo"
)

const protocolVersion = "2025-06-18"

// Refresher brings the log up to date with the transcripts before a tool
// reads it.
type Refresher func(context.Context) error

// Server handles one stdio session.
type Server struct {
	tools   map[string]tool
	order   []string
	project string // the project of the working directory, for the instructions
	refresh Refresher
	mu      sync.Mutex // one refresh at a time
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve reads newline-delimited JSON-RPC messages from in and writes
// responses to out until in ends.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if err := enc.Encode(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}}); err != nil {
				return err
			}
			continue
		}
		if len(req.ID) == 0 {
			continue // a notification needs no response
		}
		result, rerr := s.handle(ctx, req)
		if err := enc.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr}); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handle(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p) // a missing version falls back to ours
		v := protocolVersion
		if p.ProtocolVersion != "" {
			v = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "bead", "version": buildinfo.Version},
			"instructions":    instructions(s.project),
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		list := make([]map[string]any, 0, len(s.order))
		for _, name := range s.order {
			t := s.tools[name]
			list = append(list, map[string]any{
				"name": name, "description": t.description, "inputSchema": t.schema,
				"annotations": map[string]any{"readOnlyHint": true},
			})
		}
		return map[string]any{"tools": list}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		t, ok := s.tools[p.Name]
		if !ok {
			return nil, &rpcError{-32602, "unknown tool " + p.Name}
		}
		if len(p.Arguments) == 0 {
			p.Arguments = json.RawMessage("{}")
		}
		s.Refresh(ctx)
		text, err := t.call(ctx, p.Arguments)
		if err != nil {
			return toolResult(err.Error(), true), nil
		}
		return toolResult(text, false), nil
	}
	return nil, &rpcError{-32601, "method not found: " + req.Method}
}

// Refresh reads new transcript lines into the log. A failure leaves the
// log as it was, and the tools still answer from it.
func (s *Server) Refresh(ctx context.Context) {
	if s.refresh == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.refresh(ctx) // the log is still readable; bead ingest reports errors
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
}

func instructions(project string) string {
	s := "bead holds the verbatim log of every past agent session on this machine: each user message, " +
		"assistant reply, tool call and tool result, across all projects. Nothing in it is summarised. " +
		"Search it when the user refers to earlier work, when you need a decision, command, value, path or " +
		"preference that is not in this conversation, or before you ask the user to repeat something. " +
		"Start with sessions_search, then sessions_read around a hit for the context. " +
		"Use sessions_query for counts, dates and joins. Newer turns override older ones on the same subject."
	if project != "" {
		s += " The current project is \"" + project + "\"; pass it as project to narrow a search."
	}
	return s
}
