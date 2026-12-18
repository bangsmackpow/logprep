// Package digest builds the deterministic, rule-based analysis document that
// is shipped as digest.md in a bundle.
package digest

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"logprep/internal/logfiles"
	"logprep/internal/model"
)

// ChannelSummary is a package-independent view of eventlog.ChannelStatus.
type ChannelSummary struct {
	Name      string
	Kind      string
	Status    string
	Events    int
	Truncated bool
	Note      string
}

// Input is everything the digest is built from.
type Input struct {
	Host              string
	User              string
	Elevated          bool
	OSDescription     string
	Since, Until      time.Time
	Days              int
	Events            []model.Event
	Channels          []ChannelSummary
	Artifacts         []logfiles.Artifact
	MaxClusters       int
	MaxSignals        int
	MaxFileHighlights int
	EventsTruncated   bool
	EventsDropped     int
	RedactionSummary  string
	Notes             []string
}

// Cluster is a group of events sharing provider, event ID and a normalized
// message signature.
type Cluster struct {
	Key      string
	Provider string
	EventID  int
	Level    string
	Count    int
	First    time.Time
	Last     time.Time
	Channels []string
	Example  model.Event
}

// BuildClusters groups events and returns clusters sorted by severity, then
// count, then most recent occurrence.
func BuildClusters(events []model.Event) []Cluster {
	byKey := map[string]*Cluster{}
	chSets := map[string]map[string]bool{}
	for _, e := range events {
		sig := NormalizeMessage(e.Message)
		key := fmt.Sprintf("%s|%d|%s", strings.ToLower(e.Provider), e.EventID, sig)
		c, ok := byKey[key]
		if !ok {
			evCopy := e
			c = &Cluster{
				Key:      key,
				Provider: e.Provider,
				EventID:  e.EventID,
				Level:    e.Level,
				Count:    0,
				First:    e.When,
				Last:     e.When,
				Example:  evCopy,
			}
			byKey[key] = c
			chSets[key] = map[string]bool{}
		}
		c.Count++
		if e.When.Before(c.First) {
			c.First = e.When
			c.Example = e
		}
		if e.When.After(c.Last) {
			c.Last = e.When
		}
		if model.LevelRank(e.Level) < model.LevelRank(c.Level) {
			c.Level = e.Level
			c.Example = e
		}
		chSets[key][e.Channel] = true
	}
	out := make([]Cluster, 0, len(byKey))
	for k, c := range byKey {
		for ch := range chSets[k] {
			c.Channels = append(c.Channels, ch)
		}
		sort.Strings(c.Channels)
		out = append(out, *c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		ra, rb := model.LevelRank(a.Level), model.LevelRank(b.Level)
		if ra != rb {
			return ra < rb
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if !a.Last.Equal(b.Last) {
			return a.Last.After(b.Last)
		}
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		return a.EventID < b.EventID
	})
	return out
}

// SignalLabel classifies well-known crash / reboot / failure events. It
// returns a short label and true when the event is a notable signal.
func SignalLabel(e model.Event) (string, bool) {
	p := strings.ToLower(e.Provider)
	id := e.EventID
	isEventLog := p == "eventlog" || p == "microsoft-windows-eventlog"
	switch {
	case p == "microsoft-windows-kernel-power" && id == 41:
		return "Unexpected shutdown (Kernel-Power 41)", true
	case p == "microsoft-windows-kernel-general" && id == 12:
		return "System started (Kernel-General 12)", true
	case p == "microsoft-windows-kernel-general" && id == 13:
		return "System shut down (Kernel-General 13)", true
	case p == "microsoft-windows-kernel-boot" && id == 29:
		return "Boot (Kernel-Boot 29)", true
	case isEventLog && id == 6005:
		return "Event log service started — boot (EventLog 6005)", true
	case isEventLog && id == 6006:
		return "Event log service stopped — clean shutdown (EventLog 6006)", true
	case isEventLog && id == 6008:
		return "Unexpected shutdown (EventLog 6008)", true
	case isEventLog && id == 6013:
		return "Uptime report (EventLog 6013)", true
	case (p == "bugcheck" || p == "microsoft-windows-wer-systemerrorreporting") && id == 1001:
		return "Blue screen / bugcheck (WER-SystemErrorReporting 1001)", true
	case p == "microsoft-windows-whea-logger":
		return fmt.Sprintf("Hardware error (WHEA-Logger %d)", id), true
	case p == "service control manager":
		switch id {
		case 7031:
			return "Service crashed (SCM 7031)", true
		case 7034:
			return "Service terminated unexpectedly (SCM 7034)", true
		case 7000, 7009, 7023, 7024, 7026, 7043, 7030:
			return fmt.Sprintf("Service failure (SCM %d)", id), true
		}
	case p == "application error" && id == 1000:
		return "Application crash (Application Error 1000)", true
	case p == "application hang" && id == 1002:
		return "Application hang (Application Hang 1002)", true
	case p == ".net runtime" && id == 1026:
		return ".NET runtime unhandled exception (.NET Runtime 1026)", true
	case p == "windows error reporting" && (id == 1000 || id == 1001):
		return fmt.Sprintf("Windows Error Reporting (WER %d)", id), true
	case p == "microsoft-windows-resource-exhaustion-detector":
		return fmt.Sprintf("Resource exhaustion (Resource-Exhaustion-Detector %d)", id), true
	case p == "ntfs" && (id == 55 || id == 50 || id == 98 || id == 140 || id == 137):
		return fmt.Sprintf("NTFS corruption/error (Ntfs %d)", id), true
	case p == "disk" && (id == 7 || id == 11 || id == 51 || id == 153 || id == 157):
		return fmt.Sprintf("Disk error (Disk %d)", id), true
	case p == "volmgr" && id == 161:
		return "Crash dump initialization failed (volmgr 161)", true
	case p == "microsoft-windows-kernel-pnp" && (id == 219 || id == 441):
		return fmt.Sprintf("Driver failed to load (Kernel-PnP %d)", id), true
	}
	return "", false
}

// Build returns the Markdown digest.
func Build(in Input) string {
	if in.MaxClusters <= 0 {
		in.MaxClusters = 60
	}
	if in.MaxSignals <= 0 {
		in.MaxSignals = 200
	}
	if in.MaxFileHighlights <= 0 {
		in.MaxFileHighlights = 40
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# logprep digest — %s — %s\n\n", in.Host, fmtTime(in.Until))

	// ---------- Collection summary ----------
	b.WriteString("## Collection summary\n\n")
	priv := "standard user (not elevated)"
	if in.Elevated {
		priv = "elevated (administrator)"
	}
	fmt.Fprintf(&b, "- **Computer:** %s (%s)\n", in.Host, in.OSDescription)
	fmt.Fprintf(&b, "- **Collected:** %s by %s — %s\n", fmtTime(in.Until), in.User, priv)
	fmt.Fprintf(&b, "- **Window:** %s → %s (%s)\n", fmtTime(in.Since), fmtTime(in.Until), daysLabel(in.Days))
	if in.RedactionSummary != "" {
		fmt.Fprintf(&b, "- **Redaction:** %s\n", in.RedactionSummary)
	}

	// Event summary
	levelCounts := map[string]int{}
	for _, e := range in.Events {
		levelCounts[e.Level]++
	}
	channelsWithEvents := 0
	var problemChannels []ChannelSummary
	for _, ch := range in.Channels {
		if ch.Events > 0 {
			channelsWithEvents++
		}
		if ch.Status == "skipped" || ch.Status == "error" {
			problemChannels = append(problemChannels, ch)
		}
	}
	if len(in.Channels) == 0 && len(in.Events) == 0 {
		b.WriteString("- **Event Log:** not collected in this run\n")
	} else {
		fmt.Fprintf(&b, "- **Event Log:** %d events — %d critical, %d error, %d warning, %d other — from %d channels with matches (%d channels/files queried)\n",
			len(in.Events), levelCounts["critical"], levelCounts["error"], levelCounts["warning"],
			len(in.Events)-levelCounts["critical"]-levelCounts["error"]-levelCounts["warning"],
			channelsWithEvents, len(in.Channels))
		if in.EventsTruncated {
			fmt.Fprintf(&b, "- **Event Log truncation:** %d events were dropped by the total event cap (--max-events); the most severe/recent were kept\n", in.EventsDropped)
		}
		if len(problemChannels) > 0 {
			skipped, errored := 0, 0
			var names []string
			for _, ch := range problemChannels {
				if ch.Status == "skipped" {
					skipped++
				} else {
					errored++
				}
				if len(names) < 6 {
					names = append(names, ch.Name)
				}
			}
			var parts []string
			if skipped > 0 {
				parts = append(parts, fmt.Sprintf("%d skipped", skipped))
			}
			if errored > 0 {
				parts = append(parts, fmt.Sprintf("%d errored", errored))
			}
			more := ""
			if len(problemChannels) > len(names) {
				more = ", …"
			}
			fmt.Fprintf(&b, "- **Channels not collected:** %s (%s%s) — see \"Channels not collected\" below\n", strings.Join(parts, ", "), strings.Join(names, ", "), more)
			accessDenied := 0
			for _, ch := range problemChannels {
				if strings.Contains(ch.Note, "access denied") {
					accessDenied++
				}
			}
			if accessDenied > 0 && !in.Elevated {
				fmt.Fprintf(&b, "- **Privilege gap:** %d channel(s) need administrator rights. Re-run logprep as administrator (right-click → Run as administrator) for full coverage.\n", accessDenied)
			}
		}
	}

	// Artifact summary
	var textCount, presenceCount, truncatedCount, emptyCount, binaryCount, errorCount, skippedCount, totalIncluded, totalOriginal int64
	for _, a := range in.Artifacts {
		switch a.Status {
		case "included":
			textCount++
			totalIncluded += int64(a.IncludedBytes)
			totalOriginal += a.OriginalSize
		case "presence":
			presenceCount++
		case "empty":
			emptyCount++
		case "binary":
			binaryCount++
		case "error":
			errorCount++
		case "skipped":
			skippedCount++
		}
		if a.Truncated {
			truncatedCount++
		}
	}
	fmt.Fprintf(&b, "- **Log artifacts:** %d text files included (%s included from %s original), %d presence-only, %d truncated, %d empty, %d binary (not decoded), %d unreadable, %d skipped\n",
		textCount, fmtBytes(totalIncluded), fmtBytes(totalOriginal), presenceCount, truncatedCount, emptyCount, binaryCount, errorCount, skippedCount)
	b.WriteString("\n")

	// ---------- Notable signals ----------
	b.WriteString("## Notable signals (reboots, crashes, service failures, disk/NTFS/WHEA)\n\n")
	signalCount := 0
	shownSignals := 0
	for _, e := range in.Events {
		label, ok := SignalLabel(e)
		if !ok {
			continue
		}
		signalCount++
		if shownSignals >= in.MaxSignals {
			continue
		}
		shownSignals++
		fmt.Fprintf(&b, "- `%s` **%s** — %s (%d) · %s\n", fmtTime(e.When), label, e.Provider, e.EventID, e.Channel)
		if msg := model.OneLine(e.Message, 300); msg != "" {
			fmt.Fprintf(&b, "  > %s\n", msg)
		}
	}
	if signalCount == 0 {
		b.WriteString("No known crash, reboot, service-failure, disk, NTFS or WHEA signatures matched in the collected events.\n")
	} else if signalCount > shownSignals {
		fmt.Fprintf(&b, "\n_%d more notable signal(s) omitted; see timeline.md / events.jsonl._\n", signalCount-shownSignals)
	}
	b.WriteString("\n")

	// ---------- Event clusters ----------
	b.WriteString("## Event clusters (provider + event ID + message signature)\n\n")
	clusters := BuildClusters(in.Events)
	if len(clusters) == 0 {
		b.WriteString("No events were collected.\n\n")
	} else {
		shown := in.MaxClusters
		if shown > len(clusters) {
			shown = len(clusters)
		}
		fmt.Fprintf(&b, "_%d events grouped into %d clusters; %d shown, sorted by severity then count._\n\n", len(in.Events), len(clusters), shown)
		for i := 0; i < shown; i++ {
			c := clusters[i]
			fmt.Fprintf(&b, "### %d. %s — %s (Event ID %d) — %d event%s\n", i+1, strings.ToUpper(c.Level), c.Provider, c.EventID, c.Count, plural(c.Count))
			fmt.Fprintf(&b, "- Channel(s): %s · First: %s · Last: %s\n", strings.Join(c.Channels, ", "), fmtTime(c.First), fmtTime(c.Last))
			fmt.Fprintf(&b, "- Example (`%s`, record %d):\n", fmtTime(c.Example.When), c.Example.RecordID)
			fmt.Fprintf(&b, "  > %s\n\n", model.OneLine(c.Example.Message, 600))
		}
		if len(clusters) > shown {
			fmt.Fprintf(&b, "_%d more cluster(s) not shown; search events.jsonl / timeline.md for the full list._\n\n", len(clusters)-shown)
		}
	}

	// ---------- Event counts by channel ----------
	type chCounts struct {
		crit, err, warn, other, total int
		last                          time.Time
	}
	perChannel := map[string]*chCounts{}
	for _, e := range in.Events {
		cc := perChannel[e.Channel]
		if cc == nil {
			cc = &chCounts{}
			perChannel[e.Channel] = cc
		}
		switch e.Level {
		case "critical":
			cc.crit++
		case "error":
			cc.err++
		case "warning":
			cc.warn++
		default:
			cc.other++
		}
		cc.total++
		if e.When.After(cc.last) {
			cc.last = e.When
		}
	}
	if len(perChannel) > 0 {
		b.WriteString("## Event counts by channel\n\n")
		b.WriteString("| Channel | Critical | Error | Warning | Other | Total | Last event |\n|---|---:|---:|---:|---:|---:|---|\n")
		names := make([]string, 0, len(perChannel))
		for n := range perChannel {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			if perChannel[names[i]].total != perChannel[names[j]].total {
				return perChannel[names[i]].total > perChannel[names[j]].total
			}
			return names[i] < names[j]
		})
		for _, n := range names {
			cc := perChannel[n]
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %s |\n", n, cc.crit, cc.err, cc.warn, cc.other, cc.total, fmtTime(cc.last))
		}
		b.WriteString("\n")
	}

	// ---------- Channels not collected ----------
	if len(problemChannels) > 0 {
		b.WriteString("## Channels not collected\n\n")
		b.WriteString("| Channel | Status | Reason |\n|---|---|---|\n")
		for _, ch := range problemChannels {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", ch.Name, ch.Status, ch.Note)
		}
		b.WriteString("\n")
	}

	// ---------- Log file highlights ----------
	var textArts, presenceArts, problemArts []logfiles.Artifact
	for _, a := range in.Artifacts {
		switch a.Status {
		case "included":
			textArts = append(textArts, a)
		case "presence":
			presenceArts = append(presenceArts, a)
		case "error", "skipped", "binary":
			problemArts = append(problemArts, a)
		}
	}
	b.WriteString("## Log file highlights\n\n")
	if len(textArts) == 0 {
		b.WriteString("No text log files were included.\n\n")
	} else {
		// Files containing error-like lines first (in source-priority order),
		// then the remaining files by priority.
		ordered := make([]logfiles.Artifact, 0, len(textArts))
		for _, a := range textArts {
			if a.ErrorLines > 0 {
				ordered = append(ordered, a)
			}
		}
		for _, a := range textArts {
			if a.ErrorLines == 0 {
				ordered = append(ordered, a)
			}
		}
		limit := in.MaxFileHighlights
		if limit > len(ordered) {
			limit = len(ordered)
		}
		b.WriteString("_Files with error-like lines first, then remaining files in source-priority order._\n\n")
		for i := 0; i < limit; i++ {
			a := ordered[i]
			fmt.Fprintf(&b, "### `%s` — %s\n", a.ID, a.Title)
			trunc := ""
			if a.Truncated {
				trunc = fmt.Sprintf(" (showing last %s)", fmtBytes(int64(a.IncludedBytes)))
			}
			fmt.Fprintf(&b, "- Original: `%s` · Modified %s · %s%s · encoding %s · %d lines · %d error-like lines\n",
				a.OriginalPath, fmtTime(a.ModTime), fmtBytes(a.OriginalSize), trunc, a.Encoding, a.Lines, a.ErrorLines)
			if len(a.Hits) > 0 {
				b.WriteString("- Last error-like lines:\n")
				for _, h := range a.Hits {
					fmt.Fprintf(&b, "  - `%s`\n", strings.ReplaceAll(h, "`", "'"))
				}
			} else {
				b.WriteString("- No error-like keywords matched in this file.\n")
			}
			b.WriteString("\n")
		}
		if len(ordered) > limit {
			fmt.Fprintf(&b, "_%d more text log file(s) are in the bundle; see manifest.json for the full inventory._\n\n", len(ordered)-limit)
		}
	}

	if len(presenceArts) > 0 {
		b.WriteString("## Binary / presence-only artifacts\n\n")
		for _, a := range presenceArts {
			fmt.Fprintf(&b, "- `%s` — %s — modified %s — %s\n", a.OriginalPath, fmtBytes(a.OriginalSize), fmtTime(a.ModTime), a.Note)
		}
		b.WriteString("\n")
	}

	if len(problemArts) > 0 {
		b.WriteString("## Log files not included\n\n")
		shown := len(problemArts)
		if shown > 40 {
			shown = 40
		}
		for _, a := range problemArts[:shown] {
			reason := a.Error
			if reason == "" {
				reason = a.Note
			}
			fmt.Fprintf(&b, "- `%s` — %s (%s)\n", a.OriginalPath, strings.ToUpper(a.Status), reason)
		}
		if len(problemArts) > shown {
			fmt.Fprintf(&b, "_…and %d more (see manifest.json)._\n", len(problemArts)-shown)
		}
		b.WriteString("\n")
	}

	// ---------- Collection notes ----------
	if len(in.Notes) > 0 {
		b.WriteString("## Collection notes\n\n")
		for _, n := range in.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func fmtTime(t time.Time) string {
	return t.Local().Format(model.LocalTimeLayout)
}

func daysLabel(days int) string {
	if days == 1 {
		return "1 day"
	}
	if days > 0 {
		return fmt.Sprintf("%d days", days)
	}
	return "custom window"
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func fmtBytes(n int64) string {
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

// NormalizeMessage turns a message into a clustering signature: lowercase,
// GUIDs / hex / numbers replaced with placeholders, whitespace collapsed.
func NormalizeMessage(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = guidRe.ReplaceAllString(s, "{guid}")
	s = hexRe.ReplaceAllString(s, "{hex}")
	s = numRe.ReplaceAllString(s, "#")
	s = strings.Join(strings.Fields(s), " ")
	const max = 220
	if utf8.RuneCountInString(s) > max {
		rs := []rune(s)
		s = string(rs[:max])
	}
	return s
}

var (
	// 8-4-4-4-12 hex GUID, optionally wrapped in braces.
	guidRe = mustRe(`\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?`)
	hexRe  = mustRe(`\b0x[0-9a-f]+\b`)
	numRe  = mustRe(`\d+`)
)
