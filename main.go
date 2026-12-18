//go:build windows

// Command logprep collects Windows Event Log events and other Windows log
// files into an AI-readable bundle. Run with no arguments for the GUI, or
// use the "collect" subcommand for the CLI.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"logprep/internal/bundle"
	"logprep/internal/collector"
	"logprep/internal/eventlog"
	"logprep/internal/gui"
	"logprep/internal/logfiles"
)

// multiFlag collects repeatable, comma-separated flag values.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, p := range collector.SplitList(v, ",;") {
		*m = append(*m, p)
	}
	return nil
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		// Double-click / no arguments: launch the GUI.
		os.Exit(cmdGUI(nil))
	}
	switch args[0] {
	case "collect":
		os.Exit(cmdCollect(args[1:]))
	case "gui":
		os.Exit(cmdGUI(args[1:]))
	case "catalog":
		os.Exit(cmdCatalog(args[1:]))
	case "version", "--version", "-version":
		fmt.Printf("logprep %s\n", bundle.ToolVersion)
	case "help", "--help", "-h", "-help":
		printUsage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage(os.Stderr)
		os.Exit(2)
	}
}

func printUsage(w *os.File) {
	fmt.Fprintf(w, `logprep %s — collect Windows Event Log events and log files into an AI-readable bundle

USAGE
  logprep                                   Launch the GUI (same as "logprep gui")
  logprep gui [--addr 127.0.0.1:0] [--no-open]
  logprep collect [flags]                   Collect logs into a bundle folder/zip
  logprep catalog [--json]                  List built-in log locations/patterns
  logprep version

COLLECT FLAGS (defaults in brackets)
  --days N                    Look back N days [3] (ignored when --since is set)
  --since TIME                Window start: RFC3339, "YYYY-MM-DD HH:MM[:SS]" or YYYY-MM-DD
  --until TIME                Window end (default now; a bare date means end of that day)
  --out DIR                   Bundle folder [.\logprep-<host>-<timestamp>]
  --zip                       Also write <out>.zip [true]
  --events                    Collect Windows Event Log events [true]
  --files                     Collect discovered log files [true]
  --discover                  Auto-discover *.log under AppData/ProgramData [true]
  --no-live                   Skip live Event Log channels (offline --evtx only)
  --levels LIST               critical,error,warning,info,verbose or all [critical,error,warning]
  --channels SPEC             auto = classic + enabled Admin/Operational channels [auto];
                              classic = the 5 classic channels; or a comma-separated list
  --exclude-channels LIST     Comma-separated case-insensitive substrings to skip
  --max-events-per-channel N  Most recent matching events kept per channel [5000]
  --max-events N              Total event cap; most severe/recent kept [100000]
  --evtx PATHS                Offline .evtx file(s)/folder(s), comma-separated
  --scan DIR                  Extra folder to scan for log files (repeatable, comma-separated)
  --scan-ext LIST             Extensions picked up in --scan folders [%s]
  --catalog FILE              JSON catalog overlay with extra log patterns
  --problem TEXT              Problem/symptom description, injected into prompt.md
  --problem-file FILE         Read the problem description from a text/markdown file
  --context TEXT              Optional: when it started / recent changes (injected into prompt.md)
  --instructions TEXT         Optional: extra instructions for the AI (injected into prompt.md)
  --redact                    Scrub secret-like values (passwords, tokens, keys) [true]
  --redact-pii                Also mask emails, MAC and IPv4 addresses [false]
  --max-file-mb N             Per log file: keep the last N MiB [4]
  --max-total-mb N            Total decoded log text budget in MiB [200]
  --paste-bytes N             Max bytes per paste/paste-NN.md chunk [100000]
  --max-paste-packs N         Max number of paste pack files [20]
  --max-clusters N            Max event clusters in digest.md [60]
  --quiet                     Suppress progress output

EXAMPLES
  logprep collect --days 3
  logprep collect --days 3 --problem "Outlook closes when opening PDF attachments since Dec 16" --context "Started after the Dec 16 update" --out .\case-1234
  logprep collect --days 7 --scan "D:\Apps\MyService\logs" --out .\case-1234
  logprep collect --since "2026-12-18 08:00" --until "2026-12-18 12:00" --levels error,critical
  logprep collect --no-live --evtx C:\cases\other-pc\System.evtx --out .\other-pc

Then open prompt.md, describe your issue, and upload the bundle (or paste prompt.md + paste/paste-NN.md) to your AI assistant.
`, bundle.ToolVersion, strings.Join(logfiles.DefaultScanExtensions, ","))
}

func cmdCollect(args []string) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	days := fs.Int("days", 3, "look back N days")
	sinceS := fs.String("since", "", "window start")
	untilS := fs.String("until", "", "window end")
	out := fs.String("out", "", "bundle folder")
	zip := fs.Bool("zip", true, "also create <out>.zip")
	includeEvents := fs.Bool("events", true, "collect Windows Event Log events")
	includeFiles := fs.Bool("files", true, "collect discovered log files")
	discover := fs.Bool("discover", true, "auto-discover *.log under AppData/ProgramData")
	noLive := fs.Bool("no-live", false, "skip live Event Log channels")
	levelsS := fs.String("levels", "critical,error,warning", "event levels")
	channelsS := fs.String("channels", "auto", "auto, classic, or comma-separated channel names")
	excludeS := fs.String("exclude-channels", "", "channel substrings to skip")
	maxPerCh := fs.Int("max-events-per-channel", 5000, "max events kept per channel")
	maxEvents := fs.Int("max-events", 100000, "max events kept in total")
	evtxS := fs.String("evtx", "", "offline .evtx file(s)/folder(s)")
	var scans multiFlag
	fs.Var(&scans, "scan", "extra folder to scan for log files")
	scanExtS := fs.String("scan-ext", strings.Join(logfiles.DefaultScanExtensions, ","), "scan extensions")
	catalogFile := fs.String("catalog", "", "JSON catalog overlay file")
	problem := fs.String("problem", "", "problem/symptom description injected into prompt.md")
	problemFile := fs.String("problem-file", "", "read the problem description from a text/markdown file")
	contextS := fs.String("context", "", "optional: when it started / recent changes (injected into prompt.md)")
	instructions := fs.String("instructions", "", "optional: extra instructions for the AI (injected into prompt.md)")
	redactSecrets := fs.Bool("redact", true, "scrub secret-like values")
	redactPII := fs.Bool("redact-pii", false, "mask emails, MAC and IPv4 addresses")
	maxFileMB := fs.Float64("max-file-mb", 4, "per-file tail budget in MiB")
	maxTotalMB := fs.Float64("max-total-mb", 200, "total log text budget in MiB")
	pasteBytes := fs.Int("paste-bytes", 100000, "max bytes per paste pack")
	maxPacks := fs.Int("max-paste-packs", 20, "max paste pack files")
	maxClusters := fs.Int("max-clusters", 60, "max clusters in digest")
	quiet := fs.Bool("quiet", false, "suppress progress output")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument(s): %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	// Issue details injected into prompt.md.
	if *problemFile != "" {
		if strings.TrimSpace(*problem) != "" {
			fmt.Fprintln(os.Stderr, "error: use either --problem or --problem-file, not both")
			return 2
		}
		data, rerr := os.ReadFile(*problemFile)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "error: --problem-file: %v\n", rerr)
			return 2
		}
		*problem = string(data)
	}

	opts := collector.Options{
		Days:                *days,
		OutDir:              *out,
		Problem:             *problem,
		Context:             *contextS,
		Instructions:        *instructions,
		Zip:                 *zip,
		IncludeEvents:       *includeEvents,
		IncludeFiles:        *includeFiles,
		Discover:            *discover,
		NoLive:              *noLive,
		ExcludeChannels:     collector.SplitList(*excludeS, ",;"),
		EvtxInputs:          collector.SplitList(*evtxS, ",;"),
		ScanRoots:           []string(scans),
		ScanExtensions:      collector.SplitList(*scanExtS, ",;"),
		CatalogOverlay:      *catalogFile,
		RedactSecrets:       *redactSecrets,
		RedactPII:           *redactPII,
		MaxEventsPerChannel: *maxPerCh,
		MaxEvents:           *maxEvents,
		MaxFileBytes:        int64(*maxFileMB * 1024 * 1024),
		MaxTotalBytes:       int64(*maxTotalMB * 1024 * 1024),
		MaxClusters:         *maxClusters,
		MaxPasteBytes:       *pasteBytes,
		MaxPastePacks:       *maxPacks,
	}

	// Time window.
	since, sinceDateOnly, err := collector.ParseTimeArg(*sinceS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: --since: %v\n", err)
		return 2
	}
	_ = sinceDateOnly
	opts.Since = since
	until, untilDateOnly, err := collector.ParseTimeArg(*untilS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: --until: %v\n", err)
		return 2
	}
	if untilDateOnly {
		until = until.Add(24*time.Hour - time.Millisecond)
	}
	opts.Until = until

	// Levels.
	levels, err := collector.ParseLevels(*levelsS)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: --levels: %v\n", err)
		return 2
	}
	opts.Levels = levels

	// Channels.
	switch strings.ToLower(strings.TrimSpace(*channelsS)) {
	case "", "auto":
		opts.Channels = nil
		opts.ChannelsLabel = "auto"
	case "classic":
		opts.Channels = eventlog.ClassicChannels
		opts.ChannelsLabel = "classic"
	default:
		names := collector.SplitList(*channelsS, ",")
		opts.Channels = names
		opts.ChannelsLabel = strings.Join(names, ",")
	}

	if opts.MaxFileBytes <= 0 || opts.MaxTotalBytes <= 0 {
		fmt.Fprintln(os.Stderr, "error: --max-file-mb and --max-total-mb must be positive")
		return 2
	}
	if opts.MaxPasteBytes < 1000 {
		fmt.Fprintln(os.Stderr, "error: --paste-bytes must be at least 1000")
		return 2
	}
	if opts.MaxPastePacks < 1 || opts.MaxClusters < 1 {
		fmt.Fprintln(os.Stderr, "error: --max-paste-packs and --max-clusters must be at least 1")
		return 2
	}

	progress := func(stage, msg string) {
		if !*quiet {
			fmt.Printf("[%s] %s\n", stage, msg)
		}
	}
	res, err := collector.Run(opts, progress)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	printResult(res)
	return 0
}

func printResult(res *collector.Result) {
	m := res.Manifest
	lv := m.EventLog.Levels
	fmt.Println()
	fmt.Printf("Bundle : %s\n", res.Dir)
	if res.ZipPath != "" {
		fmt.Printf("Zip    : %s\n", res.ZipPath)
	}
	fmt.Printf("Events : %d (critical %d, error %d, warning %d, other %d) from %d channels with matches\n",
		m.EventLog.Total, lv["critical"], lv["error"], lv["warning"],
		m.EventLog.Total-lv["critical"]-lv["error"]-lv["warning"], m.EventLog.ChannelsCollected)
	fmt.Printf("Files  : %d text artifacts, %d presence-only, %d truncated · %d paste pack(s)\n",
		m.Totals.TextArtifacts, m.Totals.PresenceArtifacts, m.Totals.TruncatedArtifacts, m.Totals.PastePacks)
	fmt.Printf("Elapsed: %s\n", res.Duration.Round(time.Millisecond))
	if len(res.Notes) > 0 {
		fmt.Println("Notes:")
		for _, n := range res.Notes {
			fmt.Printf("  - %s\n", n)
		}
	}
	fmt.Println()
	if m.Prompt.ProblemIncluded || m.Prompt.ContextIncluded || m.Prompt.InstructionsIncluded {
		fmt.Println("Next: prompt.md already includes your issue details — give your AI the bundle")
		fmt.Println("      (upload the zip/folder, or paste prompt.md + paste/paste-01.md, paste-02.md, ... in order).")
	} else {
		fmt.Println("Next: open prompt.md, replace the Symptom line with your issue, then give your AI the bundle")
		fmt.Println("      (upload the zip/folder, or paste prompt.md + paste/paste-01.md, paste-02.md, ... in order).")
	}
}

func cmdCatalog(args []string) int {
	fs := flag.NewFlagSet("catalog", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "print as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	entries := make([]logfiles.CatalogEntry, len(logfiles.BuiltinCatalog))
	copy(entries, logfiles.BuiltinCatalog)
	for i := range entries {
		if entries[i].Kind == "" {
			entries[i].Kind = "text"
		}
	}
	if *asJSON {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Println(string(data))
		return 0
	}
	fmt.Printf("%-24s %-8s %-10s %4s  %s\n", "NAME", "KIND", "CATEGORY", "PRI", "PATTERN")
	for _, e := range entries {
		kind := e.Kind
		fmt.Printf("%-24s %-8s %-10s %4d  %s\n", e.Name, kind, e.Category, e.Priority, e.Pattern)
		if e.Title != "" || e.Note != "" {
			desc := e.Title
			if e.Note != "" {
				if desc != "" {
					desc += " — "
				}
				desc += e.Note
			}
			fmt.Printf("    %s\n", desc)
		}
	}
	fmt.Println()
	fmt.Println("Add your own patterns with --catalog <overlay.json>; see docs/CATALOG.md for the format.")
	return 0
}

func cmdGUI(args []string) int {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", "127.0.0.1:0", "listen address for the local GUI server")
	noOpen := fs.Bool("no-open", false, "do not open the browser automatically")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := gui.Run(gui.Options{Addr: *addr, NoOpen: *noOpen}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
