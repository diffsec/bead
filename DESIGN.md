# bead design

bead keeps the verbatim log of every agent session on this machine. It gives the model read-only tools to search that log. The model decides what to look up and when. bead extracts no facts, writes no summaries, scores nothing and injects nothing.

## Why this design

Version 0.1 of bead used typed facts with supersession, cue-triggered injection through a proxy, a model rerank and a nightly dream job. Each of these parts guessed in advance which information a later task would need. Every wrong guess cost something. The proxy injected facts that the turn did not need, in 7 to 13% of held-out turns. The rerank added 0.6 to 2.5 s to each turn. Facts extracted at write time lost the wording that a later question needed.

"The bitter lesson for agent memory" (https://hatchery.build/blog/the-bitter-lesson-for-agent-memory, 2 Dec 2026) reports that an agent with SQL and FTS5 search over its own raw event log matches or beats extraction-based memory systems on DolphinBench, LongMemEval and BEAM. It also reports that the margin grows with model strength. bead 0.2 follows that design. It moves compression from write time to query time, where the model knows the question.

## Data

The log is one SQLite database, `<BEAD_HOME>/log.db`. `BEAD_HOME` defaults to `~/.bead`. The driver is `modernc.org/sqlite`, so the build needs no cgo.

| Table | Contents |
| --- | --- |
| `sessions` | One row per session or subagent: id, parent, project, working directory, title, first and last turn time, turn count. |
| `turns` | One row per event: user text, assistant text, thinking, tool call or tool result. Each row has a per-session `seq`. |
| `turns_fts` | FTS5 index over `turns.text`, with the `porter unicode61` tokenizer. |
| `sources` | The byte offset that each transcript file was read to. |
| `forgotten` | The keys of deleted turns. It holds no text. |

A turn keeps its text verbatim, with two exceptions:

- The importer removes `<system-reminder>` blocks. Claude Code repeats harness text, such as CLAUDE.md, in these blocks in every session, so they would match most searches.
- The importer cuts a turn at 100,000 characters. The cut text ends with the count of characters it left out.

## Import

bead reads Claude Code transcripts. Claude Code writes them to `~/.claude/projects/<project>/<session>.jsonl`, and subagents to `<session>/subagents/agent-<id>.jsonl`. `CLAUDE_CONFIG_DIR` moves that root.

- The importer keeps lines of type `user` and `assistant`. It skips lines with `isMeta` or `isVisibleInTranscriptOnly`, and the request blobs that duplicate them. An `ai-title` line sets the session title.
- Each run starts at the stored byte offset. It reads only complete lines, so a line that Claude Code is still writing waits for the next run.
- If a file is shorter than the stored offset, the importer reads it again from the start. The unique key of each turn, `<line uuid>:<block index>`, skips turns that are already stored.
- The turns of one file and its new offset commit in one transaction.

The MCP server imports new lines before every tool call. On this Mac a first import of 223 files (942 MB) took 15.4 s and gave 92,277 turns in a 183 MB database. A run with one changed file took 132 ms.

To add another harness, write a reader that turns its transcript into `eventlog.Batch` values. The store does not change.

## Tools

`bead mcp` serves four read-only tools over stdio. The server instructions tell the model what the log holds, and they name the current project.

| Tool | Does |
| --- | --- |
| `sessions_list` | Lists sessions, newest first, with optional project and date filters. |
| `sessions_search` | Runs an FTS5 search, ranked by BM25 or by time, and returns snippets with session id and `seq`. Filters: project, session, kind, role, dates. |
| `sessions_read` | Returns a window of turns verbatim, or 5 turns either side of `around`. |
| `sessions_query` | Runs one `SELECT` or `WITH` statement. |

If a search query is not valid FTS5 syntax, bead quotes each word and runs it again with the words joined by AND.

`sessions_query` refuses writes in three ways:

- The statement must start with `SELECT` or `WITH`, and it must be one statement.
- `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM` and `load_extension` are refused.
- The query runs on a second connection that opens the file with `mode=ro` and `query_only`.

A query stops after 10 seconds. The tool returns at most `limit` rows and cuts each cell to 500 characters.

## Forget

`bead forget TEXT` shows what matches and asks for confirmation. Then it does these steps:

1. It deletes every turn that contains the text, ignoring case.
2. It clears every session title that contains the text.
3. It records the deleted keys in `forgotten`, so a later import does not add the turns again.
4. It optimizes the FTS index and truncates the WAL. With `secure_delete`, the freed pages are zeroed.
5. It moves every Claude Code transcript that contains the text to `<BEAD_HOME>/archive/claude-code/`, at the same relative path. In the archived copy, each match is replaced by `[forgotten]`, so the rest of the session stays readable.
6. It replaces the text in every file that is already in the archive.

A match covers the text as typed and as JSON escapes it, because transcripts are JSON. If an archived file still contains the text in another encoding, bead prints a warning.

Step 5 skips a transcript that changed in the last 10 minutes, because a running session can still append to it. Run the same forget again after that session ends. If Claude Code later writes a new file at an archived path, the next forget appends it to the archived file.

A moved transcript leaves `~/.claude/projects`, so `claude --resume` no longer lists that session.

A forget covers only turns that exist when it runs. A later session that repeats the text adds new turns.

## Not built yet

- The article proposes an L0 cache: a small set of values in context, each with references to its source events. bead does not build it until an eval on our own sessions shows that it helps.
- Readers for harnesses other than Claude Code.
- Sealing (encryption) of selected turns. Version 0.1 had an age vault for facts. Version 0.2 removed it.

