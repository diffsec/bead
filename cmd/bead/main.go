// Command bead keeps the verbatim log of every agent session and lets the
// model search it. See DESIGN.md.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/diffsec/bead/internal/eventlog"
	"github.com/diffsec/bead/internal/ingest"
	"github.com/diffsec/bead/internal/mcp"
)

const usage = `usage: bead <command> [flags] [args]

commands:
  setup                      Read all transcripts, then register the bead MCP server with Claude Code
                             (claude mcp add --scope user).
  ingest                     Read new lines from the Claude Code transcripts into the log.
  status                     Show the log size and where it is.
  sessions [--project P] [--since DATE] [--limit N]
                             List sessions, newest first.
  search [--project P] [--session ID] [--recent] [--limit N] QUERY
                             Full-text search over every turn.
  read SESSION [FROM [TO]]   Print turns of a session verbatim.
  query SQL                  Run one read-only SELECT over the log.
  forget [--yes] TEXT        Delete every turn that contains TEXT. Asks first. Cannot be undone.
  mcp                        Run the MCP server on stdin and stdout.

BEAD_HOME sets the data directory. The default is ~/.bead. The log is <BEAD_HOME>/log.db.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "bead:", err)
		os.Exit(1)
	}
}

func home() (string, error) {
	if h := os.Getenv("BEAD_HOME"); h != "" {
		return h, nil
	}
	u, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(u, ".bead"), nil
}

func openLog() (*eventlog.Log, error) {
	h, err := home()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(h, 0o700); err != nil {
		return nil, err
	}
	return eventlog.Open(filepath.Join(h, "log.db"))
}

func refresh(log *eventlog.Log) func(context.Context) (ingest.Report, error) {
	return func(ctx context.Context) (ingest.Report, error) {
		root, err := ingest.ClaudeCodeRoot()
		if err != nil {
			return ingest.Report{}, err
		}
		return ingest.ClaudeCode(ctx, log, root)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out io.Writer) (err error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, err := io.WriteString(out, usage)
		return err
	}
	cmd, args := args[0], args[1:]
	log, err := openLog()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, log.Close()) }()
	ingestAll := refresh(log)
	switch cmd {
	case "ingest":
		start := time.Now()
		rep, err := ingestAll(ctx)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Read %d of %d transcript files and added %d turns in %s.\n",
			rep.ReadFiles, rep.Files, rep.Added, time.Since(start).Round(time.Millisecond))
		return err
	case "status":
		st, err := log.Stats(ctx)
		if err != nil {
			return err
		}
		info, err := os.Stat(log.Path())
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "%s\n%d sessions, %d turns, %.1f MB\n", log.Path(), st.Sessions, st.Turns,
			float64(info.Size())/1e6)
		return err
	case "sessions":
		return cmdSessions(ctx, log, args, out)
	case "search":
		return cmdSearch(ctx, log, args, out)
	case "read":
		return cmdRead(ctx, log, args, out)
	case "query":
		return cmdQuery(ctx, log, args, out)
	case "forget":
		return cmdForget(ctx, log, args, in, out)
	case "mcp":
		cwd, _ := os.Getwd() // the project name is only a hint
		s := mcp.New(log, filepath.Base(cwd), func(ctx context.Context) error {
			_, err := ingestAll(ctx)
			return err
		})
		return s.Serve(ctx, in, out)
	case "setup":
		return cmdSetup(ctx, ingestAll, out)
	}
	return fmt.Errorf("unknown command %q; run bead help", cmd)
}

func cmdSessions(ctx context.Context, log *eventlog.Log, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sessions", flag.ContinueOnError)
	var f eventlog.SessionFilter
	fs.StringVar(&f.Project, "project", "", "only this project")
	fs.StringVar(&f.Since, "since", "", "only sessions active on or after this date")
	fs.IntVar(&f.Limit, "limit", 50, "at most this many")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ss, err := log.Sessions(ctx, f)
	if err != nil {
		return err
	}
	for _, s := range ss {
		if _, err := fmt.Fprintf(out, "%s  %-20s %s  %4d turns  %s\n", s.ID, s.Project, s.Started, s.Turns, s.Title); err != nil {
			return err
		}
	}
	return nil
}

func cmdSearch(ctx context.Context, log *eventlog.Log, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	var q eventlog.SearchQuery
	fs.StringVar(&q.Project, "project", "", "only this project")
	fs.StringVar(&q.Session, "session", "", "only this session")
	fs.StringVar(&q.Kind, "kind", "", "only this kind of turn")
	fs.BoolVar(&q.Recent, "recent", false, "newest first")
	fs.IntVar(&q.Limit, "limit", 20, "at most this many")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q.Text = strings.Join(fs.Args(), " ")
	hits, err := log.Search(ctx, q)
	if err != nil {
		return err
	}
	for _, h := range hits {
		if _, err := fmt.Fprintf(out, "%s #%d  %s  %s  %s %s %s\n    %s\n", h.SessionID, h.Seq, h.At, h.Project, h.Role,
			h.Kind, h.Tool, strings.Join(strings.Fields(h.Snippet), " ")); err != nil {
			return err
		}
	}
	return nil
}

func cmdRead(ctx context.Context, log *eventlog.Log, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("read: give a session id")
	}
	from, to := 1, 1<<30
	if len(args) > 1 {
		if _, err := fmt.Sscan(args[1], &from); err != nil {
			return fmt.Errorf("read: FROM: %w", err)
		}
		to = from + 20
	}
	if len(args) > 2 {
		if _, err := fmt.Sscan(args[2], &to); err != nil {
			return fmt.Errorf("read: TO: %w", err)
		}
	}
	s, turns, err := log.Read(ctx, args[0], from, to)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "session %s  %s  %q\n", s.ID, s.Project, s.Title); err != nil {
		return err
	}
	for _, t := range turns {
		if _, err := fmt.Fprintf(out, "\n#%d %s %s %s %s\n%s\n", t.Seq, t.At, t.Role, t.Kind, t.Tool, t.Text); err != nil {
			return err
		}
	}
	return nil
}

func cmdQuery(ctx context.Context, log *eventlog.Log, args []string, out io.Writer) error {
	res, err := log.Query(ctx, strings.Join(args, " "), 1000, 200)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	p := &printer{w: w}
	p.f("%s\n", strings.Join(res.Columns, "\t"))
	for _, r := range res.Rows {
		p.f("%s\n", strings.Join(r, "\t"))
	}
	if res.Truncated {
		p.f("(cut at 1000 rows)\n")
	}
	return errors.Join(p.err, w.Flush())
}

func cmdForget(ctx context.Context, log *eventlog.Log, args []string, in io.Reader, out io.Writer) error {
	fs := flag.NewFlagSet("forget", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask")
	if err := fs.Parse(args); err != nil {
		return err
	}
	needle := strings.Join(fs.Args(), " ")
	turns, titles, err := log.Matching(ctx, needle)
	if err != nil {
		return err
	}
	if len(turns) == 0 && len(titles) == 0 {
		_, err := fmt.Fprintln(out, "No turn or session title contains that text.")
		return err
	}
	p := &printer{w: out}
	p.f("%d turns and %d session titles contain the text. Examples:\n", len(turns), len(titles))
	for _, t := range turns[:min(len(turns), 5)] {
		p.f("  %s #%d %s %s: %s\n", t.SessionID, t.Seq, t.At, t.Kind, eventlog.Cut(strings.Join(strings.Fields(t.Text), " "), 100))
	}
	if !*yes {
		p.f("Delete them from the log? This cannot be undone. [y/N] ")
		if p.err != nil {
			return p.err
		}
		ans, _ := bufio.NewReader(in).ReadString('\n') // no answer means no
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			p.f("Nothing deleted.\n")
			return p.err
		}
	}
	n, err := log.Forget(ctx, needle)
	if err != nil {
		return err
	}
	p.f("Deleted %d turns. bead will not read them again from the transcripts.\n", n)
	files, err := transcriptsContaining(needle)
	if err != nil {
		return err
	}
	if len(files) > 0 {
		p.f("The text is still in %d Claude Code transcript files. bead does not change them:\n", len(files))
		for _, f := range files {
			p.f("  %s\n", f)
		}
	}
	return p.err
}

// transcriptsContaining lists the transcript files that still contain
// needle, ignoring case.
func transcriptsContaining(needle string) ([]string, error) {
	root, err := ingest.ClaudeCodeRoot()
	if err != nil {
		return nil, err
	}
	low := bytes.ToLower([]byte(needle))
	var out []string
	for _, pattern := range []string{"*/*.jsonl", "*/*/subagents/*.jsonl"} {
		files, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if bytes.Contains(bytes.ToLower(data), low) {
				out = append(out, f)
			}
		}
	}
	return out, nil
}

func cmdSetup(ctx context.Context, ingestAll func(context.Context) (ingest.Report, error), out io.Writer) error {
	start := time.Now()
	rep, err := ingestAll(ctx)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Read %d transcript files and added %d turns in %s.\n", rep.ReadFiles, rep.Added,
		time.Since(start).Round(time.Second)); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	if _, err := exec.LookPath("claude"); err != nil {
		_, err := fmt.Fprintf(out, "Claude Code is not on PATH. Register the server by hand:\n  claude mcp add --scope user bead -- %s mcp\n", exe)
		return err
	}
	if exec.CommandContext(ctx, "claude", "mcp", "get", "bead").Run() == nil {
		if b, err := exec.CommandContext(ctx, "claude", "mcp", "remove", "--scope", "user", "bead").CombinedOutput(); err != nil {
			return fmt.Errorf("claude mcp remove: %w: %s", err, b)
		}
	}
	if b, err := exec.CommandContext(ctx, "claude", "mcp", "add", "--scope", "user", "bead", "--", exe, "mcp").CombinedOutput(); err != nil {
		return fmt.Errorf("claude mcp add: %w: %s", err, b)
	}
	_, err = fmt.Fprintf(out, "Registered the bead MCP server for Claude Code (user scope): %s mcp\n", exe)
	return err
}

// printer keeps the first write error, so a run of prints needs one check.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}
