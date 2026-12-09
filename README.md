# bead

bead keeps the verbatim log of every Claude Code session on your machine in SQLite with full-text search. It gives the model four read-only MCP tools to search that log. The model decides what to look up. bead injects nothing into the prompt. DESIGN.md explains the design and the reasons for it.

## Install

```sh
CGO_ENABLED=0 go build -o ~/go/bin/bead ./cmd/bead
bead setup
```

`bead setup` imports all transcripts under `~/.claude/projects`. Then it runs `claude mcp add --scope user bead -- <path to bead> mcp`, which makes the tools available in every Claude Code session. To remove the tools, run `claude mcp remove --scope user bead`.

## Use

The model calls the tools by itself. You can run the same searches from a terminal:

```sh
bead sessions --project bead              # sessions, newest first
bead search --project bead rerank timeout # FTS5 search, ranked
bead read 76da64d9 630 646                # turns 630 to 646, verbatim
bead query "SELECT project, count(*) FROM sessions GROUP BY project"
bead status                               # log path, sessions, turns, size
```

A session id prefix works wherever a session id is needed.

## Forget

```sh
bead forget "sk-live-1234"
```

This command shows what matches and asks before it changes anything. It deletes the matching turns from the log, and they do not come back from a later import. It moves each Claude Code transcript that contains the text to `~/.bead/archive/claude-code/`, with the text replaced by `[forgotten]`. A transcript that changed in the last 10 minutes stays in place, because a session can still be writing it. Run the forget again after that session ends.

## Configuration

| Variable | Default | Effect |
| --- | --- | --- |
| `BEAD_HOME` | `~/.bead` | Directory of `log.db`. |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | bead reads transcripts from `<CLAUDE_CONFIG_DIR>/projects`. |
