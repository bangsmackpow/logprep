//go:build windows

// Package collector orchestrates Event Log collection, log file discovery,
// digest generation, and bundle writing.
package collector

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"logprep/internal/bundle"
	"logprep/internal/digest"
	"logprep/internal/eventlog"
	"logprep/internal/logfiles"
	"logprep/internal/model"
	"logprep/internal/redact"
	"logprep/internal/sysinfo"
)

// Options controls a collection run. Zero values are replaced by defaults.
type Options struct {
	Days          int
	Since         time.Time // optional; overrides Days for the start of the window
	Until         time.Time // optional; default now
	OutDir        string    // bundle folder; empty = .\logprep-<host>-<timestamp>
	Zip           bool
	IncludeEvents bool
	IncludeFiles  bool
	Discover      bool

	Channels        []string // explicit channel names; nil/empty = auto
	ChannelsLabel   string   // "auto", "classic", or comma list (for manifest)
	ExcludeChannels []string
	Levels          []int // nil/empty = all levels
	EvtxInputs      []string
	NoLive          bool

	ScanRoots      []string
	ScanExtensions []string
	CatalogOverlay string
	RedactSecrets  bool
	RedactPII      bool

	MaxEventsPerChannel int
	MaxEvents           int
	MaxFileBytes        int64
	MaxTotalBytes       int64
	MaxClusters         int
	MaxPasteBytes       int
	MaxPastePacks       int

	// Problem, Context and Instructions are written into prompt.md so the AI
	// receives the user's description of the issue. They are redacted with
	// the same redactor as log content.
	Problem      string
	Context      string
	Instructions string

	Workers int
}

// ShortHost returns a filename-safe host label of at most 16 characters.
func ShortHost(host string) string {
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == '_' {
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), "-._")
	if rs := []rune(s); len(rs) > 16 {
		s = strings.Trim(string(rs[:16]), "-._")
	}
	if s == "" {
		s = "win"
	}
	return s
}

// DefaultBundleName returns the compact default bundle folder name:
// lp-<host>-<YYMMDD>-<HHMMSS> (e.g. lp-PC1-261218-114411).
func DefaultBundleName(host string, t time.Time) string {
	return fmt.Sprintf("lp-%s-%s", ShortHost(host), t.Format("060102-150405"))
}

// Result summarizes a completed run.
type Result struct {
	Dir               string
	ZipPath           string
	Manifest          *bundle.Manifest
	Duration          time.Duration
	Events            int
	TextArtifacts     int
	PresenceArtifacts int
	Notes             []string
}

// ApplyDefaults fills zero-valued options with the documented defaults.
func ApplyDefaults(o Options) Options {
	if o.Days <= 0 && o.Since.IsZero() {
		o.Days = 3
	}
	if o.MaxEventsPerChannel <= 0 {
		o.MaxEventsPerChannel = 5000
	}
	if o.MaxEvents <= 0 {
		o.MaxEvents = 100000
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 4 << 20
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = 200 << 20
	}
	if o.MaxClusters <= 0 {
		o.MaxClusters = 60
	}
	if o.MaxPasteBytes <= 0 {
		o.MaxPasteBytes = 100000
	}
	if o.MaxPastePacks <= 0 {
		o.MaxPastePacks = 20
	}
	if o.ChannelsLabel == "" {
		o.ChannelsLabel = "auto"
	}
	return o
}

// Run performs a full collection. progress is called with a stage name
// ("events", "files", "digest", "bundle") and a human-readable message; it is
// safe to call from any goroutine.
func Run(opts Options, progress func(stage, msg string)) (*Result, error) {
	started := time.Now()
	if progress == nil {
		progress = func(string, string) {}
	}
	var progMu sync.Mutex
	rawProgress := progress
	progress = func(stage, msg string) {
		progMu.Lock()
		rawProgress(stage, msg)
		progMu.Unlock()
	}

	if opts.Days <= 0 && opts.Since.IsZero() {
		opts.Days = 3
	}
	until := opts.Until
	if until.IsZero() {
		until = time.Now()
	}
	since := opts.Since
	if since.IsZero() {
		since = until.Add(-time.Duration(opts.Days) * 24 * time.Hour)
	}
	if !since.Before(until) {
		return nil, fmt.Errorf("start of window (%s) must be before the end (%s)", since.Local().Format(model.LocalTimeLayout), until.Local().Format(model.LocalTimeLayout))
	}
	daysLabel := int(until.Sub(since).Hours()/24 + 0.5)
	if opts.Since.IsZero() {
		daysLabel = opts.Days
	}
	opts = ApplyDefaults(opts)
	if opts.Days == 0 {
		opts.Days = daysLabel
	}

	info := sysinfo.Collect()
	red := redact.New(opts.RedactSecrets, opts.RedactPII)
	var notes []string

	// ---------------- Event Log ----------------
	var events []model.Event
	var channels []eventlog.ChannelStatus
	eventsTruncated := false
	eventsDropped := 0
	if opts.IncludeEvents {
		progress("events", "Enumerating Windows Event Log channels...")
		res := eventlog.Collect(eventlog.Options{
			Since:         since,
			Until:         until,
			Channels:      opts.Channels,
			Exclude:       opts.ExcludeChannels,
			Levels:        opts.Levels,
			MaxPerChannel: opts.MaxEventsPerChannel,
			EvtxFiles:     opts.EvtxInputs,
			NoLive:        opts.NoLive,
			Workers:       opts.Workers,
			Redact:        red.Text,
			Progress: func(done, total int) {
				if done == total || done == 1 || done%25 == 0 {
					progress("events", fmt.Sprintf("Event Log: %d/%d channels/files queried", done, total))
				}
			},
		})
		events = res.Events
		channels = res.Channels
		notes = append(notes, res.Notes...)

		if len(events) > opts.MaxEvents {
			eventsDropped = len(events) - opts.MaxEvents
			eventsTruncated = true
			sort.SliceStable(events, func(i, j int) bool {
				ri, rj := model.LevelRank(events[i].Level), model.LevelRank(events[j].Level)
				if ri != rj {
					return ri < rj
				}
				if !events[i].When.Equal(events[j].When) {
					return events[i].When.After(events[j].When)
				}
				return events[i].RecordID > events[j].RecordID
			})
			events = events[:opts.MaxEvents]
			sort.SliceStable(events, func(i, j int) bool {
				if !events[i].When.Equal(events[j].When) {
					return events[i].When.Before(events[j].When)
				}
				if events[i].Channel != events[j].Channel {
					return events[i].Channel < events[j].Channel
				}
				return events[i].RecordID < events[j].RecordID
			})
			notes = append(notes, fmt.Sprintf("Event Log: total event cap (%d) reached — %d event(s) dropped; the most severe/recent events were kept", opts.MaxEvents, eventsDropped))
		}

		chWithEvents := 0
		accessDenied := 0
		for _, ch := range channels {
			if ch.Events > 0 {
				chWithEvents++
			}
			if ch.Status == "skipped" && strings.Contains(ch.Note, "access denied") {
				accessDenied++
			}
			if ch.Truncated {
				notes = append(notes, fmt.Sprintf("Event Log channel %q: %s", ch.Name, ch.Note))
			}
		}
		if accessDenied > 0 && !info.Elevated {
			notes = append(notes, fmt.Sprintf("Not running elevated: %d Event Log channel(s) were skipped for access denied (see \"Channels not collected\"). Re-run as administrator for full coverage.", accessDenied))
		}
		progress("events", fmt.Sprintf("Event Log: %d events collected from %d channel(s) with matches", len(events), chWithEvents))
	}

	// ---------------- Log files ----------------
	var artifacts []logfiles.Artifact
	if opts.IncludeFiles {
		progress("files", "Discovering log files (catalog, auto-discovery, scan folders)...")
		catalog := logfiles.BuiltinCatalog
		if opts.CatalogOverlay != "" {
			overlay, err := logfiles.LoadCatalogFile(opts.CatalogOverlay)
			if err != nil {
				notes = append(notes, "catalog overlay ignored: "+err.Error())
			} else {
				catalog = logfiles.MergeCatalog(logfiles.BuiltinCatalog, overlay)
				notes = append(notes, fmt.Sprintf("custom catalog overlay loaded: %s (%d entries)", opts.CatalogOverlay, len(overlay)))
			}
		}
		if !opts.Discover {
			filtered := make([]logfiles.CatalogEntry, 0, len(catalog))
			for _, e := range catalog {
				if !e.Loose {
					filtered = append(filtered, e)
				}
			}
			catalog = filtered
		}
		scanExts := opts.ScanExtensions
		if len(scanExts) == 0 {
			scanExts = logfiles.DefaultScanExtensions
		}
		cands, dnotes := logfiles.Discover(logfiles.DiscoverOptions{
			Since:          since,
			Until:          until,
			Catalog:        catalog,
			ScanRoots:      opts.ScanRoots,
			ScanExtensions: scanExts,
		})
		notes = append(notes, dnotes...)
		if len(cands) > 0 {
			progress("files", fmt.Sprintf("Discovered %d candidate log file(s); reading and decoding...", len(cands)))
		}
		artifacts, notes = readCandidates(cands, opts, red, notes, progress)
	}

	// ---------------- Digest ----------------
	progress("digest", "Building digest...")
	chSummaries := make([]digest.ChannelSummary, 0, len(channels))
	for _, ch := range channels {
		chSummaries = append(chSummaries, digest.ChannelSummary{
			Name: ch.Name, Kind: ch.Kind, Status: ch.Status, Events: ch.Events, Truncated: ch.Truncated, Note: ch.Note,
		})
	}
	redSummary := redactionSummaryText(red, opts.RedactSecrets, opts.RedactPII)
	digestText := digest.Build(digest.Input{
		Host:             info.Hostname,
		User:             info.User,
		Elevated:         info.Elevated,
		OSDescription:    info.OS.Description(),
		Since:            since,
		Until:            until,
		Days:             daysLabel,
		Events:           events,
		Channels:         chSummaries,
		Artifacts:        artifacts,
		MaxClusters:      opts.MaxClusters,
		EventsTruncated:  eventsTruncated,
		EventsDropped:    eventsDropped,
		RedactionSummary: redSummary,
		Notes:            notes,
	})

	// ---------------- Bundle ----------------
	outDir := opts.OutDir
	if strings.TrimSpace(outDir) == "" {
		outDir = DefaultBundleName(info.Hostname, started)
	}
	outDir = uniqueDir(outDir)
	progress("bundle", "Writing bundle files...")

	levelNames := []string{"all"}
	if len(opts.Levels) > 0 {
		levelNames = nil
		for _, l := range opts.Levels {
			levelNames = append(levelNames, model.LevelName(l))
		}
	}
	rec := bundle.CollectOptions{
		Days:                daysLabel,
		IncludeEvents:       opts.IncludeEvents,
		IncludeFiles:        opts.IncludeFiles,
		Discover:            opts.Discover,
		Levels:              levelNames,
		Channels:            opts.ChannelsLabel,
		ExcludeChannels:     opts.ExcludeChannels,
		EvtxInputs:          opts.EvtxInputs,
		NoLive:              opts.NoLive,
		ScanRoots:           opts.ScanRoots,
		ScanExtensions:      opts.ScanExtensions,
		CatalogOverlay:      opts.CatalogOverlay,
		RedactSecrets:       opts.RedactSecrets,
		RedactPII:           opts.RedactPII,
		MaxEventsPerChannel: opts.MaxEventsPerChannel,
		MaxEvents:           opts.MaxEvents,
		MaxFileBytes:        opts.MaxFileBytes,
		MaxTotalBytes:       opts.MaxTotalBytes,
		MaxClusters:         opts.MaxClusters,
		PasteBytes:          opts.MaxPasteBytes,
		MaxPastePacks:       opts.MaxPastePacks,
	}

	redInfo := bundle.RedactionSummary{
		SecretsEnabled: opts.RedactSecrets,
		PIIEnabled:     opts.RedactPII,
		Replacements:   red.Total(),
		ByRule:         red.Counts(),
	}
	bres, err := bundle.Write(bundle.Input{
		Info:             info,
		Now:              started,
		Since:            since,
		Until:            until,
		Days:             daysLabel,
		Events:           events,
		Channels:         channels,
		Artifacts:        artifacts,
		Digest:           digestText,
		Notes:            notes,
		Options:          rec,
		Redaction:        redInfo,
		RedactionSummary: redSummary,
		EventsTruncated:  eventsTruncated,
		EventsDropped:    eventsDropped,
		OutDir:           outDir,
		Zip:              opts.Zip,
		PasteBytes:       opts.MaxPasteBytes,
		MaxPastePacks:    opts.MaxPastePacks,
		Problem:          red.Text(strings.TrimSpace(opts.Problem)),
		Context:          red.Text(strings.TrimSpace(opts.Context)),
		Instructions:     red.Text(strings.TrimSpace(opts.Instructions)),
	})
	if err != nil {
		return nil, err
	}

	res := &Result{
		Dir:               bres.Dir,
		ZipPath:           bres.ZipPath,
		Manifest:          bres.Manifest,
		Duration:          time.Since(started),
		Events:            len(events),
		TextArtifacts:     bres.Manifest.Totals.TextArtifacts,
		PresenceArtifacts: bres.Manifest.Totals.PresenceArtifacts,
		Notes:             notes,
	}
	msg := fmt.Sprintf("Done: %d events, %d log files, %d presence-only artifacts in %s", res.Events, res.TextArtifacts, res.PresenceArtifacts, res.Dir)
	progress("done", msg)
	return res, nil
}

func readCandidates(cands []logfiles.Candidate, opts Options, red *redact.Redactor, notes []string, progress func(string, string)) ([]logfiles.Artifact, []string) {
	maxPerFile := opts.MaxFileBytes
	maxTotal := opts.MaxTotalBytes
	if maxPerFile <= 0 {
		maxPerFile = 4 << 20
	}
	if maxTotal <= 0 {
		maxTotal = 200 << 20
	}

	// Plan per-file budgets up front (in priority order) using estimated
	// sizes, then read and redact files concurrently.
	perFile := make([]int64, len(cands))
	presence := make([]bool, len(cands))
	budgetLeft := maxTotal
	for i, c := range cands {
		if c.Entry.Kind == "presence" {
			presence[i] = true
			continue
		}
		if budgetLeft <= 0 {
			continue
		}
		limit := maxPerFile
		if budgetLeft < limit {
			limit = budgetLeft
		}
		perFile[i] = limit
		expected := c.Size
		if expected > limit {
			expected = limit
		}
		budgetLeft -= expected
	}

	type readResult struct {
		content logfiles.Content
		err     error
	}
	results := make([]readResult, len(cands))
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > 8 {
		workers = 8
	}
	if workers < 1 {
		workers = 1
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	var doneCount atomic.Int64
	totalToRead := 0
	for i := range cands {
		if !presence[i] && perFile[i] > 0 {
			totalToRead++
		}
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				c, rerr := logfiles.ReadArtifact(cands[i].Path, perFile[i], red.Text)
				results[i] = readResult{content: c, err: rerr}
				n := int(doneCount.Add(1))
				if n%20 == 0 || n == totalToRead {
					progress("files", fmt.Sprintf("Read %d/%d log files...", n, totalToRead))
				}
			}
		}()
	}
	for i := range cands {
		if !presence[i] && perFile[i] > 0 {
			jobs <- i
		}
	}
	close(jobs)
	wg.Wait()

	artifacts := make([]logfiles.Artifact, 0, len(cands))
	var includedTotal int64
	for i, c := range cands {
		a := logfiles.Artifact{
			ID:           c.ID,
			Source:       c.Entry.Name,
			Title:        c.Entry.Title,
			Category:     c.Entry.Category,
			OriginalPath: c.Path,
			ModTime:      c.ModTime,
			OriginalSize: c.Size,
			Kind:         c.Entry.Kind,
			Note:         c.Entry.Note,
			Priority:     c.Entry.Priority,
		}
		if presence[i] {
			a.Status = "presence"
			if a.Note == "" {
				a.Note = "binary/presence-only artifact (content not copied)"
			}
			artifacts = append(artifacts, a)
			continue
		}
		if perFile[i] <= 0 {
			a.Status = "skipped"
			a.Error = fmt.Sprintf("total bundle size budget reached (%s)", humanBytes(maxTotal))
			artifacts = append(artifacts, a)
			continue
		}
		res := results[i]
		if res.err != nil {
			a.Status = "error"
			a.Error = res.err.Error()
			artifacts = append(artifacts, a)
			continue
		}
		content := res.content
		a.Truncated = content.Truncated
		a.Encoding = content.Encoding
		a.Note = joinNotes(a.Note, content.Note)
		if content.Empty {
			a.Status = "empty"
			if a.Note == "" {
				a.Note = "empty file — no content included"
			}
			artifacts = append(artifacts, a)
			continue
		}
		if content.Binary {
			a.Status = "binary"
			a.Encoding = "binary"
			artifacts = append(artifacts, a)
			continue
		}
		if includedTotal >= maxTotal {
			a.Status = "skipped"
			a.Error = fmt.Sprintf("total bundle size budget reached (%s)", humanBytes(maxTotal))
			artifacts = append(artifacts, a)
			continue
		}
		a.Status = "included"
		a.Content = content.Text
		a.IncludedBytes = len(content.Text)
		a.SHA256 = bundle.SHA256Hex(content.Text)
		st := logfiles.AnalyzeText(content.Text, 6)
		a.Lines = st.Lines
		a.ErrorLines = st.ErrorLines
		a.Hits = st.Hits
		includedTotal += int64(a.IncludedBytes)
		artifacts = append(artifacts, a)
	}
	return artifacts, notes
}

func redactionSummaryText(red *redact.Redactor, secrets, pii bool) string {
	switch {
	case secrets && pii:
		return fmt.Sprintf("secret patterns scrubbed and PII redacted (%d replacements; see manifest.json)", red.Total())
	case secrets:
		return fmt.Sprintf("secret patterns scrubbed (%d replacements) — usernames, paths, IPs left intact; PII redaction off", red.Total())
	case pii:
		return fmt.Sprintf("PII redacted (%d replacements) — secret scrubbing off", red.Total())
	default:
		return "none — secrets and PII left as-is"
	}
}

func joinNotes(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "; " + b
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// uniqueDir returns base if it does not exist yet, otherwise base-2, base-3...
func uniqueDir(base string) string {
	if _, err := os.Stat(base); os.IsNotExist(err) {
		return base
	}
	for n := 2; n < 1000; n++ {
		cand := fmt.Sprintf("%s-%d", base, n)
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base, time.Now().UnixNano())
}
