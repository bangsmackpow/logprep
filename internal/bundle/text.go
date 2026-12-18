package bundle

import (
	"fmt"
	"strings"
	"time"
)

// PromptInfo records which user-supplied prompt inputs were injected into
// prompt.md. The text itself is not duplicated into manifest.json.
type PromptInfo struct {
	ProblemIncluded      bool `json:"problem_included"`
	ContextIncluded      bool `json:"context_included"`
	InstructionsIncluded bool `json:"instructions_included"`
}

const promptHeader = `# AI troubleshooting prompt (logprep bundle)

You are a senior Windows systems engineer and incident responder. I collected Windows Event Log events and log files from my machine with a tool called logprep; the artifacts are in this bundle (` + "`START_HERE.md`" + ` describes the layout, ` + "`manifest.json`" + ` is the machine-readable inventory).

## My issue

`

const promptDefaultIssue = "> **Symptom / question:** _<replace this line with what is going wrong, when it started, what you saw on screen, and any error text you already have>_\n"

const promptBody = `
## How to investigate

1. Start with ` + "`digest.md`" + `: ranked error clusters, notable crash/reboot/disk/NTFS/service-failure signals, channel counts, and per-file highlights.
2. Use ` + "`timeline.md`" + ` (or the ` + "`paste/paste-NN.md`" + ` packs) for chronological context, and ` + "`logs/...`" + ` for raw excerpts of the discovered log files. ` + "`events.jsonl`" + ` contains the complete normalized event records (full messages and EventData).
3. Correlate Event Viewer entries with the log files by timestamp. Prefer evidence over guesses.
4. If the bundle is truncated or something important is missing (for example the Security channel was skipped because logprep was not run as administrator), say what I should collect next and how.

## What to return

1. **Most likely root cause(s)** — ranked, each backed by concrete evidence (file, timestamp, provider, event ID, quoted line).
2. **Timeline of what happened** — concise and ordered.
3. **Resolution plan** — exact steps/commands (PowerShell where useful), safest first, with risks called out.
4. **Verification** — how to confirm the fix and what to watch in the logs afterwards.
5. **Open questions / missing data** — anything you still need from me.

Do not invent log entries. If the evidence is weak, label it as a hypothesis and suggest the next diagnostic step.
`

// PromptText is the default prompt used when no issue details were supplied.
const PromptText = promptHeader + promptDefaultIssue + promptBody

// BuildPrompt returns prompt.md with the user's problem description, context
// and extra instructions injected into the "My issue" section.
func BuildPrompt(problem, context, instructions string) string {
	problem = strings.TrimSpace(problem)
	context = strings.TrimSpace(context)
	instructions = strings.TrimSpace(instructions)
	if problem == "" && context == "" && instructions == "" {
		return PromptText
	}
	var b strings.Builder
	b.WriteString(promptHeader)
	if problem != "" {
		b.WriteString("**Problem / question:**\n\n")
		b.WriteString(problem)
		b.WriteString("\n")
	} else {
		b.WriteString(promptDefaultIssue)
	}
	if context != "" {
		b.WriteString("\n**When it started / recent changes:**\n\n")
		b.WriteString(context)
		b.WriteString("\n")
	}
	if instructions != "" {
		b.WriteString("\n**Additional instructions for the AI:**\n\n")
		b.WriteString(instructions)
		b.WriteString("\n")
	}
	b.WriteString(promptBody)
	return b.String()
}

// issueParts lists the user-supplied prompt inputs that are present.
func issueParts(in Input) []string {
	var parts []string
	if strings.TrimSpace(in.Problem) != "" {
		parts = append(parts, "problem description")
	}
	if strings.TrimSpace(in.Context) != "" {
		parts = append(parts, "when it started / recent changes")
	}
	if strings.TrimSpace(in.Instructions) != "" {
		parts = append(parts, "extra instructions for the AI")
	}
	return parts
}

func fmtLocal(t time.Time) string {
	return t.Local().Format("2006-01-02 15:04:05 -07:00")
}

func buildStartHere(in Input, m *Manifest, zipName string) string {
	var b strings.Builder
	host := in.Info.Hostname
	parts := issueParts(in)

	fmt.Fprintf(&b, "# logprep bundle — %s — %s\n\n", host, fmtLocal(in.Now))
	fmt.Fprintf(&b, "Snapshot of Windows Event Log events and log files from **%s** (%s), collected for AI-assisted error hunting.\n\n", host, in.Info.OS.Description())

	// ---- Start here ----
	b.WriteString("## Start here\n\n")
	if zipName != "" {
		fmt.Fprintf(&b, "1. Give your AI assistant the bundle: upload `%s` (or all files in this folder), or paste `prompt.md` followed by `paste/paste-01.md`, `paste-02.md`, … in order.\n", zipName)
	} else {
		b.WriteString("1. Give your AI assistant the bundle: upload the files in this folder, or paste `prompt.md` followed by `paste/paste-01.md`, `paste-02.md`, … in order.\n")
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, "2. `prompt.md` already includes your %s — review it and add anything missing before sending.\n", strings.Join(parts, ", "))
	} else {
		b.WriteString("2. In `prompt.md`, replace the **Symptom / question** placeholder with your description of the problem (what happened, when it started, exact error text).\n")
	}
	b.WriteString("3. Send it. The prompt explains how to use `digest.md`, `timeline.md`, `logs/` and `events.jsonl`, and asks for ranked root causes, a timeline, a resolution plan, and verification steps.\n\n")

	// ---- Contents ----
	b.WriteString("## What is in this bundle\n\n")
	b.WriteString("| Path | Contents |\n|---|---|\n")
	b.WriteString("| `prompt.md` | Ready-to-send prompt template — put your symptom description here |\n")
	b.WriteString("| `digest.md` | Rule-based digest: notable crash/reboot/disk/service signals, error clusters, channel counts, log-file highlights |\n")
	b.WriteString("| `timeline.md` | All collected events, oldest first, one line each: `time \\| LEVEL \\| channel \\| provider (event ID) \\| message` |\n")
	b.WriteString("| `events.jsonl` | The same events normalized as JSON Lines (full messages + EventData) |\n")
	b.WriteString("| `logs/` | Decoded UTF-8 excerpts of discovered log files (original folder layout preserved) |\n")
	b.WriteString("| `paste/paste-NN.md` | Chunked text packs for chat AIs that only accept pasted text (prompt, digest, timeline, then top log files) |\n")
	b.WriteString("| `manifest.json` | Machine-readable inventory: host/OS, window, options, per-channel status, artifacts with SHA-256 and truncation flags |\n\n")

	// ---- Collection summary ----
	b.WriteString("## Collection summary\n\n")
	priv := "standard user (not elevated)"
	if in.Info.Elevated {
		priv = "elevated (administrator)"
	}
	fmt.Fprintf(&b, "- **Computer:** %s — %s\n", host, in.Info.OS.Description())
	fmt.Fprintf(&b, "- **User / privilege:** %s — %s\n", in.Info.User, priv)
	fmt.Fprintf(&b, "- **Window:** %s → %s (%s)\n", fmtLocal(in.Since), fmtLocal(in.Until), daysLabel(m.Window.Days))

	el := m.EventLog
	if len(in.Channels) == 0 && len(in.Events) == 0 {
		b.WriteString("- **Event Log:** not collected in this run\n")
	} else {
		lv := el.Levels
		fmt.Fprintf(&b, "- **Event Log:** %d events — %d critical, %d error, %d warning, %d other — from %d channels with matches (%d channels/files queried)\n",
			el.Total, lv["critical"], lv["error"], lv["warning"], el.Total-lv["critical"]-lv["error"]-lv["warning"], el.ChannelsCollected, el.ChannelsQueried)
		if el.Truncated {
			fmt.Fprintf(&b, "- **Event Log truncation:** %d event(s) dropped by the total event cap; the most severe/recent were kept\n", el.DroppedByTotalCap)
		}
	}
	t := m.Totals
	fmt.Fprintf(&b, "- **Log files:** %d text artifacts included (%s included of %s original), %d presence-only, %d truncated\n",
		t.TextArtifacts, fmtBytes(t.ArtifactBytesIncluded), fmtBytes(t.ArtifactBytesOriginal), t.PresenceArtifacts, t.TruncatedArtifacts)
	if t.PastePacks > 0 {
		if t.PasteTruncated {
			fmt.Fprintf(&b, "- **Paste packs:** %d files — cover the prompt, digest and timeline, plus %d of %d text log files (cap reached; the full set is in the bundle files)\n",
				t.PastePacks, t.PasteCoveredFiles, t.PasteTotalFiles)
		} else {
			fmt.Fprintf(&b, "- **Paste packs:** %d files — cover the prompt, digest, timeline and all %d text log files\n", t.PastePacks, t.PasteTotalFiles)
		}
	}
	if in.RedactionSummary != "" {
		fmt.Fprintf(&b, "- **Redaction:** %s\n", in.RedactionSummary)
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, "- **Prompt:** issue details included in `prompt.md` (%s)\n", strings.Join(parts, ", "))
	}
	b.WriteString("\n")

	// ---- Caveats ----
	b.WriteString("## Caveats for the AI / analyst\n\n")
	if !in.Info.Elevated {
		b.WriteString("- **Privilege:** collected as a standard user. The Security event log and some protected folders/files are only readable with elevation, so they may be missing or listed as skipped. For full coverage, run logprep as administrator (right-click → Run as administrator) and collect again.\n")
	} else {
		b.WriteString("- **Privilege:** collected with administrator rights; no privilege-related skips are expected.\n")
	}
	if t.TruncatedArtifacts > 0 || el.Truncated {
		fmt.Fprintf(&b, "- **Truncation:** files larger than the per-file limit are represented by their last bytes; noisy channels are capped to their most recent events. Every truncation is flagged in `manifest.json` (`truncated: true`).\n")
	} else {
		b.WriteString("- **Truncation:** no file or channel in this bundle was truncated.\n")
	}
	b.WriteString("- **Binary artifacts:** crash dumps (`.dmp`) and ETW traces (`.etl`) are recorded as presence-only in `manifest.json`; their contents are not decoded.\n")
	b.WriteString("- **Discovery scope:** a curated catalog of Windows and common application log locations, loose auto-discovery of `*.log` files under the user profile and `%ProgramData%` modified inside the window, plus any explicitly scanned folders. Random non-log files on the disk are not included.\n")
	b.WriteString("- **Timestamps:** `digest.md` and `timeline.md` use local time with UTC offset; `events.jsonl` carries both UTC (`time`) and local (`time_local`).\n")
	b.WriteString("- **Digest is deterministic:** clusters and notable signals come from rules, not from an LLM. Treat them as an index into the raw events and log files.\n")
	if len(in.Notes) > 0 {
		b.WriteString("\n### Collection notes\n\n")
		for _, n := range in.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	b.WriteString("\n")
	return b.String()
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
