package bundle

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"logprep/internal/eventlog"
	"logprep/internal/logfiles"
	"logprep/internal/model"
	"logprep/internal/sysinfo"
)

func TestBuildPastePacks(t *testing.T) {
	sections := []Section{
		{Name: "a", Text: "alpha\nbeta\ngamma\n"},
		{Name: "b", Text: "delta\nepsilon\n"},
	}
	packs, fully, truncated := BuildPastePacks(sections, 60, 20)
	if truncated {
		t.Error("unexpected truncation with generous pack cap")
	}
	if !fully[0] || !fully[1] {
		t.Errorf("sections not fully covered: %v", fully)
	}
	if len(packs) < 2 {
		t.Errorf("expected multiple packs, got %d", len(packs))
	}
	for i, p := range packs {
		if len(p) > 60 {
			t.Errorf("pack %d is %d bytes, over 60", i, len(p))
		}
	}
	joined := strings.Join(packs, "")
	for _, want := range []string{"alpha", "gamma", "===== b =====", "epsilon"} {
		if !strings.Contains(joined, want) {
			t.Errorf("packs missing %q", want)
		}
	}

	// Pack cap reached: second section cannot be covered.
	long := strings.Repeat("line\n", 30)
	big := []Section{{Name: "one", Text: long}, {Name: "two", Text: long}, {Name: "three", Text: long}}
	packs, fully, truncated = BuildPastePacks(big, 50, 1)
	if !truncated || len(packs) != 1 {
		t.Errorf("cap: truncated=%v packs=%d", truncated, len(packs))
	}
	if fully[1] || fully[2] {
		t.Errorf("sections after the cap should not be marked fully covered: %v", fully)
	}

	// A single line larger than a pack is hard-split.
	packs, fully, truncated = BuildPastePacks([]Section{{Name: "long", Text: strings.Repeat("y", 95) + "\n"}}, 30, 10)
	if truncated || !fully[0] {
		t.Errorf("long line: truncated=%v fully=%v", truncated, fully)
	}
	if len(packs) < 4 {
		t.Errorf("expected several packs for long line, got %d", len(packs))
	}
	totalY := 0
	for _, p := range packs {
		if len(p) > 30 {
			t.Errorf("pack over limit: %d bytes", len(p))
		}
		totalY += strings.Count(p, "y")
	}
	if totalY != 95 {
		t.Errorf("long line lost data: %d y's, want 95", totalY)
	}

	// Empty input still yields valid output.
	packs, _, truncated = BuildPastePacks(nil, 30, 5)
	if len(packs) != 0 || truncated {
		t.Errorf("empty input: packs=%d truncated=%v", len(packs), truncated)
	}
}

func testInput(outDir string) Input {
	loc := time.FixedZone("CST", -6*3600)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, loc)
	ev := model.Event{
		When:       now.Add(-time.Hour),
		TimeUTC:    now.Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"),
		TimeLocal:  now.Add(-time.Hour).Format("2006-01-02T15:04:05.000-07:00"),
		Channel:    "System",
		Level:      "error",
		LevelValue: 2,
		Provider:   "Service Control Manager",
		EventID:    7031,
		RecordID:   42,
		Message:    "The Print Spooler service terminated unexpectedly. UNIQUE_EVENT_MSG",
		Data:       []model.Field{{Name: "param1", Value: "Print Spooler"}},
	}
	return Input{
		Info: sysinfo.Info{
			Hostname: "HOST1",
			User:     `DOM\alice`,
			Elevated: false,
			OS:       sysinfo.OSInfo{ProductName: "Windows 11 Pro", Build: "26300", UBR: "1", Arch: "amd64"},
			Timezone: "Central Standard Time",
		},
		Now:    now,
		Since:  now.Add(-72 * time.Hour),
		Until:  now,
		Days:   3,
		Events: []model.Event{ev},
		Channels: []eventlog.ChannelStatus{
			{Name: "System", Kind: "live", Status: "ok", Events: 1},
			{Name: "Security", Kind: "live", Status: "skipped", Note: "access denied — needs administrator"},
		},
		Artifacts: []logfiles.Artifact{
			{
				ID: "logs/cbs/CBS.log", Source: "cbs", Title: "Component-Based Servicing (CBS)", Category: "windows",
				OriginalPath: `C:\Windows\Logs\CBS\CBS.log`, ModTime: now, OriginalSize: 8192,
				IncludedBytes: 40, Truncated: true, Encoding: "utf-8", Kind: "text", Status: "included",
				Content: "UNIQUE_ARTIFACT_CONTENT_XYZ\nsecond line\n", Lines: 2, ErrorLines: 1,
				SHA256: SHA256Hex("UNIQUE_ARTIFACT_CONTENT_XYZ\nsecond line\n"),
			},
			{
				ID: "logs/minidump/x.dmp", Source: "minidump", Title: "Minidump", Category: "crash",
				OriginalPath: `C:\Windows\Minidump\x.dmp`, ModTime: now, OriginalSize: 1024,
				Kind: "presence", Status: "presence", Note: "Kernel crash dump (presence only)",
			},
			{
				ID: "logs/app/0001.log", Source: "localappdata-discovery", Title: "Discovered logs", Category: "app",
				OriginalPath: `C:\Users\alice\AppData\Local\x\0001.log`, ModTime: now, OriginalSize: 2048,
				Kind: "text", Status: "binary", Encoding: "binary", Note: "binary content — not treated as text",
			},
		},
		Digest: "# digest\n\nDIGEST_MARKER\n",
		Notes:  []string{"note one"},
		Options: CollectOptions{
			Days: 3, IncludeEvents: true, IncludeFiles: true, Levels: []string{"critical", "error", "warning"}, Channels: "auto",
		},
		Redaction:        RedactionSummary{SecretsEnabled: true, Replacements: 3, ByRule: map[string]int64{"key_value_secret": 3}},
		RedactionSummary: "secret patterns scrubbed (3 replacements)",
		OutDir:           outDir,
		Zip:              true,
		PasteBytes:       100000,
		MaxPastePacks:    20,
	}
}

func TestWriteBundle(t *testing.T) {
	base := t.TempDir()
	outDir := filepath.Join(base, "logprep-HOST1-20261218-120000")
	in := testInput(outDir)
	res, err := Write(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Dir != outDir || res.ZipPath != outDir+".zip" {
		t.Fatalf("result paths: dir=%q zip=%q", res.Dir, res.ZipPath)
	}

	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(data)
	}

	// START_HERE.md
	sh := read("START_HERE.md")
	for _, want := range []string{
		"# logprep bundle — HOST1",
		"logprep-HOST1-20261218-120000.zip",
		"Symptom / question",
		"standard user (not elevated)",
		"**Privilege:** collected as a standard user",
		"**Event Log:** 1 events — 0 critical, 1 error, 0 warning, 0 other — from 1 channels with matches (2 channels/files queried)",
		"**Log files:** 1 text artifacts included",
		"1 presence-only, 1 truncated",
		"secret patterns scrubbed (3 replacements)",
		"note one",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("START_HERE.md missing %q\n----\n%s", want, sh)
		}
	}

	// prompt.md and digest.md
	if p := read("prompt.md"); p != PromptText || !strings.Contains(p, "Symptom / question") {
		t.Error("prompt.md does not match PromptText")
	}
	if d := read("digest.md"); d != in.Digest {
		t.Error("digest.md content mismatch")
	}

	// timeline.md
	tl := read("timeline.md")
	for _, want := range []string{
		"# logprep event timeline — HOST1",
		"# Events: 1 (critical 0, error 1, warning 0, other 0)",
		"| ERROR | System | Service Control Manager (7031) | The Print Spooler service terminated unexpectedly. UNIQUE_EVENT_MSG",
	} {
		if !strings.Contains(tl, want) {
			t.Errorf("timeline.md missing %q\n----\n%s", want, tl)
		}
	}

	// events.jsonl
	lines := strings.Split(strings.TrimSpace(read("events.jsonl")), "\n")
	if len(lines) != 1 {
		t.Fatalf("events.jsonl has %d lines, want 1", len(lines))
	}
	var decoded model.Event
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("events.jsonl not valid JSON: %v", err)
	}
	if decoded.Message != in.Events[0].Message || decoded.Provider != "Service Control Manager" || decoded.EventID != 7031 {
		t.Errorf("decoded event = %+v", decoded)
	}
	if len(decoded.Data) != 1 || decoded.Data[0].Name != "param1" {
		t.Errorf("decoded event data = %+v", decoded.Data)
	}

	// Raw log artifact with truncation marker.
	raw := read("logs/cbs/CBS.log")
	if !strings.HasPrefix(raw, "[logprep: truncated — showing the last 40 B of 8.0 KiB") {
		t.Errorf("truncation marker missing: %q", raw)
	}
	if !strings.Contains(raw, "UNIQUE_ARTIFACT_CONTENT_XYZ") {
		t.Error("artifact content missing")
	}
	// Presence-only artifacts are not written into logs/.
	if _, err := os.Stat(filepath.Join(outDir, "logs", "minidump", "x.dmp")); !os.IsNotExist(err) {
		t.Error("presence-only artifact should not be written to logs/")
	}
	if _, err := os.Stat(filepath.Join(outDir, "logs", "app", "0001.log")); !os.IsNotExist(err) {
		t.Error("binary artifact should not be written to logs/")
	}

	// manifest.json
	manifestText := read("manifest.json")
	for _, leak := range []string{"UNIQUE_ARTIFACT_CONTENT_XYZ", "UNIQUE_EVENT_MSG"} {
		if strings.Contains(manifestText, leak) {
			t.Errorf("manifest.json leaked runtime-only content %q", leak)
		}
	}
	var m Manifest
	if err := json.Unmarshal([]byte(manifestText), &m); err != nil {
		t.Fatalf("manifest.json invalid: %v", err)
	}
	if m.Tool.Name != "logprep" || m.Tool.Version != ToolVersion {
		t.Errorf("tool info = %+v", m.Tool)
	}
	if m.Host != "HOST1" || m.Elevated || m.Window.Days != 3 || m.Window.Timezone != "Central Standard Time" {
		t.Errorf("manifest header wrong: %+v", m)
	}
	if m.EventLog.Total != 1 || m.EventLog.Levels["error"] != 1 || m.EventLog.ChannelsCollected != 1 || m.EventLog.ChannelsQueried != 2 {
		t.Errorf("event log summary = %+v", m.EventLog)
	}
	if len(m.EventLog.Channels) != 2 || m.EventLog.Channels[1].Status != "skipped" {
		t.Errorf("channels = %+v", m.EventLog.Channels)
	}
	if len(m.Artifacts) != 3 || m.Artifacts[0].SHA256 == "" || m.Artifacts[2].Status != "binary" {
		t.Errorf("artifacts = %+v", m.Artifacts)
	}
	if m.Totals.Events != 1 || m.Totals.TextArtifacts != 1 || m.Totals.PresenceArtifacts != 1 ||
		m.Totals.TruncatedArtifacts != 1 || m.Totals.PastePacks == 0 || m.Totals.PasteCoveredFiles != 1 || m.Totals.PasteTotalFiles != 1 || m.Totals.PasteTruncated {
		t.Errorf("totals = %+v", m.Totals)
	}
	if m.Redaction.Replacements != 3 || !m.Redaction.SecretsEnabled || m.Redaction.PIIEnabled {
		t.Errorf("redaction = %+v", m.Redaction)
	}
	if m.ZipFile != "logprep-HOST1-20261218-120000.zip" {
		t.Errorf("zip_file = %q", m.ZipFile)
	}
	if len(m.PastePacks) == 0 || m.PastePacks[0].File != "paste/paste-01.md" {
		t.Errorf("paste packs = %+v", m.PastePacks)
	}
	if len(m.Notes) != 1 || m.Notes[0] != "note one" {
		t.Errorf("notes = %v", m.Notes)
	}

	// Paste packs contain prompt, digest, timeline and the log artifact.
	var allPaste strings.Builder
	for _, p := range m.PastePacks {
		allPaste.WriteString(read(p.File))
	}
	for _, want := range []string{"Symptom / question", "DIGEST_MARKER", "Service Control Manager (7031)", "UNIQUE_ARTIFACT_CONTENT_XYZ", "logprep paste pack 1 of"} {
		if !strings.Contains(allPaste.String(), want) {
			t.Errorf("paste packs missing %q", want)
		}
	}

	// Zip archive exists with a top-level folder and expected entries.
	zr, err := zip.OpenReader(res.ZipPath)
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	defer zr.Close()
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{
		"logprep-HOST1-20261218-120000/START_HERE.md",
		"logprep-HOST1-20261218-120000/manifest.json",
		"logprep-HOST1-20261218-120000/events.jsonl",
		"logprep-HOST1-20261218-120000/logs/cbs/CBS.log",
		"logprep-HOST1-20261218-120000/paste/paste-01.md",
	} {
		if !names[want] {
			t.Errorf("zip missing %q (has %v)", want, names)
		}
	}
}

func TestWriteBundleNoZipAndPasteCap(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "bundle")
	in := testInput(outDir)
	in.Zip = false
	in.PasteBytes = 200
	in.MaxPastePacks = 1
	res, err := Write(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.ZipPath != "" {
		t.Errorf("ZipPath = %q, want empty", res.ZipPath)
	}
	if _, err := os.Stat(outDir + ".zip"); !os.IsNotExist(err) {
		t.Error("zip should not be created when Zip=false")
	}
	if !res.Manifest.Totals.PasteTruncated || res.Manifest.Totals.PastePacks != 1 {
		t.Errorf("paste totals = %+v", res.Manifest.Totals)
	}
	if res.Manifest.ZipFile != "" {
		t.Errorf("zip_file = %q, want empty", res.Manifest.ZipFile)
	}
	sh, err := os.ReadFile(filepath.Join(outDir, "START_HERE.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sh), "cap reached") {
		t.Errorf("START_HERE.md should mention the paste pack cap:\n%s", sh)
	}
	if !strings.Contains(string(sh), "or paste `prompt.md` followed by") {
		t.Errorf("START_HERE.md should describe the paste flow without zip")
	}
}

func TestSHA256Hex(t *testing.T) {
	if got := SHA256Hex(""); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("SHA256Hex(empty) = %s", got)
	}
}

func TestBuildPrompt(t *testing.T) {
	if got := BuildPrompt("", "", ""); got != PromptText {
		t.Error("empty fields should return PromptText unchanged")
	}
	if got := BuildPrompt("  ", "\n", "\t"); got != PromptText {
		t.Error("whitespace-only fields should return PromptText unchanged")
	}
	got := BuildPrompt("Outlook closes when opening PDFs.", "Started after the Dec 16 update.", "Focus on Application Error 1000.")
	for _, want := range []string{
		"## My issue\n\n**Problem / question:**\n\nOutlook closes when opening PDFs.\n",
		"**When it started / recent changes:**\n\nStarted after the Dec 16 update.\n",
		"**Additional instructions for the AI:**\n\nFocus on Application Error 1000.\n",
		"## How to investigate",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("prompt missing %q\n----\n%s", want, got)
		}
	}
	if strings.Contains(got, "Symptom / question") {
		t.Error("placeholder should be replaced when a problem is provided")
	}
	iP := strings.Index(got, "Problem / question")
	iC := strings.Index(got, "When it started")
	iI := strings.Index(got, "Additional instructions")
	iH := strings.Index(got, "## How to investigate")
	if !(iP >= 0 && iP < iC && iC < iI && iI < iH) {
		t.Errorf("section order wrong: problem=%d context=%d instructions=%d body=%d", iP, iC, iI, iH)
	}

	// Context only: placeholder stays, instructions section is omitted.
	got = BuildPrompt("", "Only context.", "")
	if !strings.Contains(got, "Symptom / question") ||
		!strings.Contains(got, "**When it started / recent changes:**\n\nOnly context.\n") ||
		strings.Contains(got, "Additional instructions") {
		t.Errorf("context-only prompt wrong:\n%s", got)
	}
}

func TestWriteBundleWithIssue(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "lp-HOST1-261218-120000")
	in := testInput(outDir)
	in.Problem = "Docker Desktop fails to start with WSL error."
	in.Context = "Started after the Dec 17 update."
	in.Instructions = "Give me PowerShell commands."
	res, err := Write(in)
	if err != nil {
		t.Fatal(err)
	}
	prompt, err := os.ReadFile(filepath.Join(outDir, "prompt.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Docker Desktop fails to start with WSL error.",
		"Started after the Dec 17 update.",
		"Give me PowerShell commands.",
		"## How to investigate",
	} {
		if !strings.Contains(string(prompt), want) {
			t.Errorf("prompt.md missing %q", want)
		}
	}
	if !res.Manifest.Prompt.ProblemIncluded || !res.Manifest.Prompt.ContextIncluded || !res.Manifest.Prompt.InstructionsIncluded {
		t.Errorf("manifest prompt flags = %+v", res.Manifest.Prompt)
	}
	// The manifest records flags only; it must not duplicate the issue text.
	mt, _ := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	if strings.Contains(string(mt), "Docker Desktop fails") {
		t.Error("manifest.json leaked the issue text")
	}
	sh, _ := os.ReadFile(filepath.Join(outDir, "START_HERE.md"))
	for _, want := range []string{
		"already includes your problem description, when it started / recent changes, extra instructions for the AI",
		"issue details included in `prompt.md`",
	} {
		if !strings.Contains(string(sh), want) {
			t.Errorf("START_HERE.md missing %q\n----\n%s", want, sh)
		}
	}
	paste, _ := os.ReadFile(filepath.Join(outDir, "paste", "paste-01.md"))
	if !strings.Contains(string(paste), "Docker Desktop fails to start with WSL error.") {
		t.Error("paste pack does not contain the customized prompt")
	}
	zr, err := zip.OpenReader(res.ZipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	found := false
	for _, f := range zr.File {
		if f.Name == "lp-HOST1-261218-120000/prompt.md" {
			found = true
		}
	}
	if !found {
		t.Error("zip missing short-prefixed prompt.md entry")
	}
}

func TestWriteBundleNoIssuePromptFlags(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "b")
	res, err := Write(testInput(outDir))
	if err != nil {
		t.Fatal(err)
	}
	if res.Manifest.Prompt.ProblemIncluded || res.Manifest.Prompt.ContextIncluded || res.Manifest.Prompt.InstructionsIncluded {
		t.Errorf("prompt flags should be false without issue input: %+v", res.Manifest.Prompt)
	}
}
