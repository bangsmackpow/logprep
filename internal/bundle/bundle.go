// Package bundle assembles the logprep output folder: manifest, digest,
// timeline, normalized events, decoded log artifacts, paste packs, and zip.
package bundle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"logprep/internal/eventlog"
	"logprep/internal/logfiles"
	"logprep/internal/model"
	"logprep/internal/sysinfo"
)

const (
	ToolName    = "logprep"
	ToolVersion = "0.2.0"
)

// ToolInfo identifies the tool that produced the bundle.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CollectOptions records the effective collection options in the manifest.
type CollectOptions struct {
	Days                int      `json:"days"`
	IncludeEvents       bool     `json:"include_events"`
	IncludeFiles        bool     `json:"include_files"`
	Discover            bool     `json:"discover"`
	Levels              []string `json:"levels,omitempty"`
	Channels            string   `json:"channels"`
	ExcludeChannels     []string `json:"exclude_channels,omitempty"`
	EvtxInputs          []string `json:"evtx_inputs,omitempty"`
	NoLive              bool     `json:"no_live,omitempty"`
	ScanRoots           []string `json:"scan_roots,omitempty"`
	ScanExtensions      []string `json:"scan_extensions,omitempty"`
	CatalogOverlay      string   `json:"catalog_overlay,omitempty"`
	RedactSecrets       bool     `json:"redact_secrets"`
	RedactPII           bool     `json:"redact_pii"`
	MaxEventsPerChannel int      `json:"max_events_per_channel"`
	MaxEvents           int      `json:"max_events"`
	MaxFileBytes        int64    `json:"max_file_bytes"`
	MaxTotalBytes       int64    `json:"max_total_bytes"`
	MaxClusters         int      `json:"max_clusters"`
	PasteBytes          int      `json:"paste_bytes"`
	MaxPastePacks       int      `json:"max_paste_packs"`
}

// RedactionSummary records what redaction did.
type RedactionSummary struct {
	SecretsEnabled bool             `json:"secrets_enabled"`
	PIIEnabled     bool             `json:"pii_enabled"`
	Replacements   int64            `json:"replacements"`
	ByRule         map[string]int64 `json:"by_rule,omitempty"`
}

// WindowInfo describes the time window covered by the bundle.
type WindowInfo struct {
	Since      string `json:"since"`
	Until      string `json:"until"`
	SinceLocal string `json:"since_local"`
	UntilLocal string `json:"until_local"`
	Days       int    `json:"days"`
	Timezone   string `json:"timezone"`
}

// EventLogSummary summarizes the Event Log portion of the bundle.
type EventLogSummary struct {
	Total             int                      `json:"total"`
	Levels            map[string]int           `json:"levels"`
	ChannelsCollected int                      `json:"channels_with_events"`
	ChannelsQueried   int                      `json:"channels_queried"`
	Truncated         bool                     `json:"truncated"`
	DroppedByTotalCap int                      `json:"dropped_by_total_cap,omitempty"`
	Channels          []eventlog.ChannelStatus `json:"channels"`
}

// PastePack describes one paste pack file.
type PastePack struct {
	File  string `json:"file"`
	Bytes int    `json:"bytes"`
}

// Totals summarizes bundle contents.
type Totals struct {
	Events                int   `json:"events"`
	TextArtifacts         int   `json:"text_artifacts"`
	PresenceArtifacts     int   `json:"presence_artifacts"`
	ArtifactBytesIncluded int64 `json:"artifact_bytes_included"`
	ArtifactBytesOriginal int64 `json:"artifact_bytes_original"`
	TruncatedArtifacts    int   `json:"truncated_artifacts"`
	PastePacks            int   `json:"paste_packs"`
	PasteCoveredFiles     int   `json:"paste_covered_files"`
	PasteTotalFiles       int   `json:"paste_total_files"`
	PasteTruncated        bool  `json:"paste_truncated"`
}

// Manifest is written as manifest.json.
type Manifest struct {
	Tool        ToolInfo            `json:"tool"`
	CollectedAt time.Time           `json:"collected_at"`
	Host        string              `json:"host"`
	User        string              `json:"user"`
	Elevated    bool                `json:"elevated"`
	OS          sysinfo.OSInfo      `json:"os"`
	Timezone    string              `json:"timezone"`
	Window      WindowInfo          `json:"window"`
	Options     CollectOptions      `json:"options"`
	EventLog    EventLogSummary     `json:"event_log"`
	Artifacts   []logfiles.Artifact `json:"artifacts"`
	Redaction   RedactionSummary    `json:"redaction"`
	Prompt      PromptInfo          `json:"prompt"`
	Totals      Totals              `json:"totals"`
	PastePacks  []PastePack         `json:"paste_packs"`
	ZipFile     string              `json:"zip_file,omitempty"`
	Notes       []string            `json:"notes,omitempty"`
	Files       []string            `json:"files"`
}

// Input is everything needed to write a bundle.
type Input struct {
	Info             sysinfo.Info
	Now              time.Time
	Since, Until     time.Time
	Days             int
	Events           []model.Event
	Channels         []eventlog.ChannelStatus
	Artifacts        []logfiles.Artifact
	Digest           string
	Notes            []string
	Options          CollectOptions
	Redaction        RedactionSummary
	RedactionSummary string
	EventsTruncated  bool
	EventsDropped    int
	OutDir           string
	Zip              bool
	PasteBytes       int
	MaxPastePacks    int

	// User-supplied issue details injected into prompt.md (already redacted
	// by the caller when redaction is enabled).
	Problem      string
	Context      string
	Instructions string
}

// Result describes the written bundle.
type Result struct {
	Dir      string
	ZipPath  string
	Manifest *Manifest
}

// TimelineText renders timeline.md.
func TimelineText(in Input) string {
	var b strings.Builder
	levelCounts := map[string]int{}
	for _, e := range in.Events {
		levelCounts[e.Level]++
	}
	host := in.Info.Hostname
	fmt.Fprintf(&b, "# logprep event timeline — %s\n", host)
	fmt.Fprintf(&b, "# Window: %s → %s\n", fmtLocal(in.Since), fmtLocal(in.Until))
	fmt.Fprintf(&b, "# Events: %d (critical %d, error %d, warning %d, other %d)\n",
		len(in.Events), levelCounts["critical"], levelCounts["error"], levelCounts["warning"],
		len(in.Events)-levelCounts["critical"]-levelCounts["error"]-levelCounts["warning"])
	b.WriteString("# Format: <local time with UTC offset> | <LEVEL> | <channel> | <provider> (<event id>) | <message>\n")
	for _, e := range in.Events {
		b.WriteString(e.TimelineLine())
		b.WriteByte('\n')
	}
	return b.String()
}

// Write creates the bundle directory and (optionally) its zip archive.
func Write(in Input) (*Result, error) {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	if in.PasteBytes <= 0 {
		in.PasteBytes = 100000
	}
	if in.MaxPastePacks <= 0 {
		in.MaxPastePacks = 20
	}
	if in.Days <= 0 {
		days := int(in.Until.Sub(in.Since).Hours()/24 + 0.5)
		if days < 1 {
			days = 1
		}
		in.Days = days
	}
	outDir := filepath.Clean(in.OutDir)
	if outDir == "" || outDir == "." {
		return nil, fmt.Errorf("output directory is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}
	writeFile := func(rel string, data []byte) error {
		full := filepath.Join(outDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		return os.WriteFile(full, data, 0o644)
	}

	// 1. Decoded log artifacts.
	for i := range in.Artifacts {
		a := &in.Artifacts[i]
		if a.Status != "included" {
			continue
		}
		content := a.Content
		if a.Truncated {
			marker := fmt.Sprintf("[logprep: truncated — showing the last %s of %s of the original file; older content omitted]\n\n",
				fmtBytes(int64(len(content))), fmtBytes(a.OriginalSize))
			content = marker + content
		}
		if err := writeFile(a.ID, []byte(content)); err != nil {
			return nil, fmt.Errorf("write artifact %s: %w", a.ID, err)
		}
	}

	// 2. Timeline, normalized events, prompt, digest.
	timeline := TimelineText(in)
	if err := writeFile("timeline.md", []byte(timeline)); err != nil {
		return nil, err
	}
	var jsonl bytes.Buffer
	for _, e := range in.Events {
		line, err := json.Marshal(e)
		if err != nil {
			return nil, fmt.Errorf("marshal event: %w", err)
		}
		jsonl.Write(line)
		jsonl.WriteByte('\n')
	}
	if err := writeFile("events.jsonl", jsonl.Bytes()); err != nil {
		return nil, err
	}
	promptText := BuildPrompt(in.Problem, in.Context, in.Instructions)
	if err := writeFile("prompt.md", []byte(promptText)); err != nil {
		return nil, err
	}
	if err := writeFile("digest.md", []byte(in.Digest)); err != nil {
		return nil, err
	}

	// 3. Paste packs: prompt, digest, timeline, then text log artifacts.
	sections := []Section{
		{Name: "prompt.md", Text: promptText},
		{Name: "digest.md", Text: in.Digest},
		{Name: "timeline.md", Text: timeline},
	}
	var textArtifactIdx []int
	for i, a := range in.Artifacts {
		if a.Status == "included" && a.Content != "" {
			sections = append(sections, Section{
				Name: fmt.Sprintf("log file: %s  [%s]", a.OriginalPath, a.ID),
				Text: a.Content,
			})
			textArtifactIdx = append(textArtifactIdx, i)
		}
	}
	rawPacks, fully, pasteTruncated := BuildPastePacks(sections, in.PasteBytes, in.MaxPastePacks)
	var packs []PastePack
	for i, p := range rawPacks {
		header := fmt.Sprintf("<!-- logprep paste pack %d of %d | host %s | %s → %s -->\n",
			i+1, len(rawPacks), in.Info.Hostname, fmtLocal(in.Since), fmtLocal(in.Until))
		data := []byte(header + p)
		name := fmt.Sprintf("paste/paste-%02d.md", i+1)
		if err := writeFile(name, data); err != nil {
			return nil, err
		}
		packs = append(packs, PastePack{File: name, Bytes: len(data)})
	}
	coveredFiles := 0
	for k := range textArtifactIdx {
		if 3+k < len(fully) && fully[3+k] {
			coveredFiles++
		}
	}

	// 4. Manifest.
	artifacts := in.Artifacts
	if artifacts == nil {
		artifacts = []logfiles.Artifact{}
	}
	channels := in.Channels
	if channels == nil {
		channels = []eventlog.ChannelStatus{}
	}
	levelCounts := map[string]int{"critical": 0, "error": 0, "warning": 0}
	for _, e := range in.Events {
		levelCounts[e.Level]++
	}
	chWithEvents := 0
	for _, ch := range channels {
		if ch.Events > 0 {
			chWithEvents++
		}
	}
	totals := Totals{Events: len(in.Events)}
	for _, a := range artifacts {
		switch a.Status {
		case "included":
			totals.TextArtifacts++
			totals.ArtifactBytesIncluded += int64(a.IncludedBytes)
			totals.ArtifactBytesOriginal += a.OriginalSize
		case "presence":
			totals.PresenceArtifacts++
		}
		if a.Truncated {
			totals.TruncatedArtifacts++
		}
	}
	totals.PastePacks = len(packs)
	totals.PasteCoveredFiles = coveredFiles
	totals.PasteTotalFiles = len(textArtifactIdx)
	totals.PasteTruncated = pasteTruncated && coveredFiles < len(textArtifactIdx)

	zipPath := ""
	zipName := ""
	if in.Zip {
		zipPath = outDir + ".zip"
		zipName = filepath.Base(zipPath)
	}
	opts := in.Options
	opts.PasteBytes = in.PasteBytes
	opts.MaxPastePacks = in.MaxPastePacks

	m := &Manifest{
		Tool:        ToolInfo{Name: ToolName, Version: ToolVersion},
		CollectedAt: in.Now,
		Host:        in.Info.Hostname,
		User:        in.Info.User,
		Elevated:    in.Info.Elevated,
		OS:          in.Info.OS,
		Timezone:    in.Info.Timezone,
		Window: WindowInfo{
			Since:      in.Since.UTC().Format(time.RFC3339),
			Until:      in.Until.UTC().Format(time.RFC3339),
			SinceLocal: in.Since.Local().Format(time.RFC3339),
			UntilLocal: in.Until.Local().Format(time.RFC3339),
			Days:       in.Days,
			Timezone:   in.Info.Timezone,
		},
		Options: opts,
		EventLog: EventLogSummary{
			Total:             len(in.Events),
			Levels:            levelCounts,
			ChannelsCollected: chWithEvents,
			ChannelsQueried:   len(channels),
			Truncated:         in.EventsTruncated,
			DroppedByTotalCap: in.EventsDropped,
			Channels:          channels,
		},
		Artifacts: artifacts,
		Redaction: in.Redaction,
		Prompt: PromptInfo{
			ProblemIncluded:      strings.TrimSpace(in.Problem) != "",
			ContextIncluded:      strings.TrimSpace(in.Context) != "",
			InstructionsIncluded: strings.TrimSpace(in.Instructions) != "",
		},
		Totals:     totals,
		PastePacks: packs,
		ZipFile:    zipName,
		Notes:      in.Notes,
		Files: []string{
			"START_HERE.md", "prompt.md", "digest.md", "timeline.md", "events.jsonl",
			"manifest.json", "logs/", "paste/",
		},
	}
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := writeFile("manifest.json", manifestBytes); err != nil {
		return nil, err
	}

	// 5. START_HERE.md (references the final manifest numbers).
	startHere := buildStartHere(in, m, zipName)
	if err := writeFile("START_HERE.md", []byte(startHere)); err != nil {
		return nil, err
	}

	// 6. Zip archive.
	if in.Zip {
		if err := ZipDir(outDir, zipPath); err != nil {
			return nil, fmt.Errorf("bundle folder written to %s but zip failed: %w", outDir, err)
		}
	}
	return &Result{Dir: outDir, ZipPath: zipPath, Manifest: m}, nil
}

// SHA256Hex returns the hex sha256 of s.
func SHA256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
