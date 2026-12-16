# bead

Bead indexes local Claude Code and Oh My Pi (OMP) sessions in SQLite with full-text search. Four read-only MCP tools let the model look up past messages, tool calls, and results. Bead injects nothing into the prompt. See [DESIGN.md](DESIGN.md).

## Install

```sh
brew install ihavespoons/tap/bead
```

Prebuilt binaries and SHA-256 checksums for macOS and Linux (arm64 and x86-64) are on the [Releases page](https://github.com/diffsec/bead/releases). To build from source: `CGO_ENABLED=0 go build -o ~/go/bin/bead ./cmd/bead`.

### Oh My Pi

Add `bead` to `mcpServers` in `~/.omp/agent/mcp.json`, preserving existing entries. If you use a different OMP agent directory, edit its `mcp.json` instead.

```json
{
  "mcpServers": {
    "bead": {
      "command": "bead",
      "args": ["mcp"],
      "timeout": 180000
    }
  }
}
```

Run `bead ingest` once to index existing sessions, then start a new OMP session. Bead refreshes the index on each MCP tool call. Use an absolute executable path if `bead` is not on OMP's `PATH`. Remove the `bead` entry to unregister it.

### Claude Code

Run `bead setup` to import transcripts and register the MCP server in Claude Code's user scope. Remove it with `claude mcp remove --scope user bead`.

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

This command shows what matches and asks before it changes anything. It deletes matching turns from the log and blocks their reimport. It moves older matching Claude Code and OMP transcripts to `~/.bead/archive/<harness>/`, replacing the text with `[forgotten]`. Moved sessions are no longer available to resume in the harness. Transcripts changed in the last 10 minutes stay in place; run forget again after those sessions end. This does not erase OMP artifacts or other copies outside the transcript and Bead log.

## Configuration

| Variable | Default | Effect |
| --- | --- | --- |
| `BEAD_HOME` | `~/.bead` | Directory of `log.db`. |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | bead reads transcripts from `<CLAUDE_CONFIG_DIR>/projects`. |
| `PI_CODING_AGENT_DIR` | `~/.omp/agent` | Bead reads OMP transcripts from this agent directory's `sessions` subdirectory. |
| `OMP_SESSION_DIR` | `<PI_CODING_AGENT_DIR>/sessions` | Override for OMP transcripts, e.g. when using `omp --session-dir`. |

## Releasing

Push the release commit to `main` first. Then push a `vMAJOR.MINOR.PATCH` tag separately to run the release workflow. Once the release is published, update the tap's `Formula/bead.rb` URLs and hashes from its `checksums.txt`.
