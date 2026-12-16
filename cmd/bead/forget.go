package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/diffsec/bead/internal/eventlog"
	"github.com/diffsec/bead/internal/ingest"
)

// An agent may still be appending to a recently changed transcript.
const activeWindow = 10 * time.Minute

// cmdForget deletes the matching turns from the log. Then it moves every
// transcript that contains the text to <BEAD_HOME>/archive, with the text
// replaced by [forgotten], so the transcript keeps everything else.
func cmdForget(ctx context.Context, log *eventlog.Log, args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("forget", flag.ContinueOnError)
	yes := flags.Bool("yes", false, "do not ask")
	if err := flags.Parse(args); err != nil {
		return err
	}
	needle := strings.Join(flags.Args(), " ")
	if strings.TrimSpace(needle) == "" {
		return errors.New("forget: the text to match is empty")
	}
	if _, err := ingest.All(ctx, log); err != nil {
		return err
	}
	turns, titles, err := log.Matching(ctx, needle)
	if err != nil {
		return err
	}
	sets, err := ingest.TranscriptSets()
	if err != nil {
		return err
	}
	h, err := home()
	if err != nil {
		return err
	}
	re := needleRe(needle)
	type relocation struct{ src, dst string }
	var move []relocation
	var active []string
	archives := make([]string, 0, len(sets))
	archivedCount := 0
	for _, set := range sets {
		archive := filepath.Join(h, "archive", set.Name)
		archives = append(archives, archive)
		archived, err := transcriptsUnder(archive, needle)
		if err != nil {
			return err
		}
		archivedCount += len(archived)
		paths, err := set.Paths()
		if err != nil {
			return err
		}
		for _, path := range paths {
			info, err := os.Stat(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			data, err := os.ReadFile(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if !set.IsTranscript(data) || !re.Match(data) {
				continue
			}
			if time.Since(info.ModTime()) < activeWindow {
				active = append(active, path)
				continue
			}
			rel, err := filepath.Rel(set.Root, path)
			if err != nil {
				return err
			}
			move = append(move, relocation{path, filepath.Join(archive, rel)})
		}
	}
	p := &printer{w: out}
	if len(turns) == 0 && len(titles) == 0 && len(move) == 0 && len(active) == 0 && archivedCount == 0 {
		p.f("No turn, session title or transcript contains that text.\n")
		return p.err
	}
	p.f("%d turns and %d session titles in the log contain the text, %d transcript files, and %d archived transcripts.\n",
		len(turns), len(titles), len(move)+len(active), archivedCount)
	for _, t := range turns[:min(len(turns), 5)] {
		p.f("  %s #%d %s %s: %s\n", t.SessionID, t.Seq, t.At, t.Kind, eventlog.Cut(strings.Join(strings.Fields(t.Text), " "), 100))
	}
	if len(move) > 0 {
		p.f("These transcripts will be archived with the text replaced by [forgotten]:\n")
		for _, f := range move {
			p.f("  %s -> %s\n", f.src, f.dst)
		}
	}
	if !*yes {
		p.f("Go ahead? This cannot be undone. [y/N] ")
		if p.err != nil {
			return p.err
		}
		ans, _ := bufio.NewReader(in).ReadString('\n') // no answer means no
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			p.f("Nothing changed.\n")
			return p.err
		}
	}
	n, err := log.Forget(ctx, needle)
	if err != nil {
		return err
	}
	p.f("Deleted %d turns from the log. bead will not read them again from the transcripts.\n", n)
	for _, f := range move {
		clean, err := archiveRedacted(f.src, f.dst, needle)
		if err != nil {
			return err
		}
		if !clean {
			p.f("WARNING: %s still contains the text in another encoding.\n", f.dst)
		}
	}
	changed := 0
	for _, archive := range archives {
		files, err := redactArchive(archive, needle)
		if err != nil {
			return err
		}
		changed += len(files)
	}
	if changed > 0 {
		p.f("Replaced the text in %d archived transcripts.\n", changed)
	}
	if len(move) > 0 {
		p.f("Moved %d transcripts to %s.\n", len(move), filepath.Join(h, "archive"))
	}
	if len(active) > 0 {
		p.f("%d transcripts changed in the last %s, so a session may still be writing them. They were not moved:\n",
			len(active), activeWindow)
		for _, f := range active {
			p.f("  %s\n", f)
		}
		p.f("Run the same bead forget again after those sessions end.\n")
	}
	return p.err
}

// transcriptsUnder lists every file under dir that contains needle.
func transcriptsUnder(dir, needle string) (out []string, err error) {
	re := needleRe(needle)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == dir {
			return filepath.SkipDir
		}
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil && re.Match(data) {
			out = append(out, path)
		}
		return err
	})
	return out, err
}

// needleRe matches needle as typed and as JSON escapes it, ignoring case.
// Transcripts are JSON, so a quote or a newline in the text appears
// escaped in the file.
func needleRe(needle string) *regexp.Regexp {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(needle) // encoding a string cannot fail
	escaped := strings.TrimSuffix(strings.TrimSpace(buf.String()), `"`)[1:]
	alts := []string{regexp.QuoteMeta(needle)}
	if escaped != needle {
		alts = append(alts, regexp.QuoteMeta(escaped))
	}
	return regexp.MustCompile(`(?i)` + strings.Join(alts, "|"))
}

// archiveRedacted appends src to dst with every match of needle replaced,
// then removes src. An archive that exists already is kept: an agent can
// write a new file at the same path later, and both parts stay.
// clean is false if dst still contains the needle.
func archiveRedacted(src, dst, needle string) (clean bool, err error) {
	data, err := os.ReadFile(src)
	if err != nil {
		return false, err
	}
	old, err := os.ReadFile(dst)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if clean, err = writeRedacted(dst, append(old, data...), needle); err != nil {
		return false, err
	}
	return clean, os.Remove(src)
}

// redactArchive replaces needle in every archived transcript that
// contains it. It returns the files it changed.
func redactArchive(archive, needle string) (changed []string, err error) {
	re := needleRe(needle)
	err = filepath.WalkDir(archive, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && path == archive {
			return filepath.SkipDir
		}
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil || !re.Match(data) {
			return err
		}
		if _, err := writeRedacted(path, data, needle); err != nil {
			return err
		}
		changed = append(changed, path)
		return nil
	})
	return changed, err
}

func writeRedacted(dst string, data []byte, needle string) (clean bool, err error) {
	data = needleRe(needle).ReplaceAll(data, []byte("[forgotten]"))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false, err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return false, err
	}
	return !bytes.Contains(bytes.ToLower(data), bytes.ToLower([]byte(needle))), nil
}
