package digest

import (
	"strings"
	"testing"
	"time"

	"logprep/internal/logfiles"
	"logprep/internal/model"
)

func TestNormalizeMessage(t *testing.T) {
	a := "Failed to open package {A1B2C3D4-1111-2222-3333-444455556666} with HRESULT 0x800f0805 at 12:30:45 (process 1234)"
	b := "Failed to open package {FFFFFFFF-AAAA-BBBB-CCCC-DDDDEEEEFFFF} with HRESULT 0x80070005 at 01:02:03 (process 99)"
	if NormalizeMessage(a) != NormalizeMessage(b) {
		t.Fatalf("signatures differ:\n%q\n%q", NormalizeMessage(a), NormalizeMessage(b))
	}
	sig := NormalizeMessage(a)
	for _, want := range []string{"{guid}", "{hex}", "#:#:#", "(process #)"} {
		if !strings.Contains(sig, want) {
			t.Errorf("signature %q missing %q", sig, want)
		}
	}
	// Long messages are capped at 220 runes.
	long := strings.Repeat("word ", 200)
	if n := len([]rune(NormalizeMessage(long))); n > 220 {
		t.Errorf("signature length = %d, want <= 220", n)
	}
}

func ev(ts time.Time, level, channel, provider string, id int, message string, rec int64) model.Event {
	return model.Event{
		When:       ts,
		TimeUTC:    ts.UTC().Format(time.RFC3339),
		Channel:    channel,
		Level:      level,
		LevelValue: 2,
		Provider:   provider,
		EventID:    id,
		RecordID:   rec,
		Message:    message,
	}
}

func TestBuildClusters(t *testing.T) {
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		ev(base, "error", "System", "Microsoft-Windows-Kernel-Power", 41, "Rebooted without cleanly shutting down. Bugcheck 0x00000001 at 12:00:01", 1),
		ev(base.Add(10*time.Minute), "error", "System", "Microsoft-Windows-Kernel-Power", 41, "Rebooted without cleanly shutting down. Bugcheck 0x00000002 at 12:00:02", 2),
		ev(base.Add(1*time.Minute), "warning", "System", "Service Control Manager", 7031, "The Print Spooler service terminated unexpectedly.", 3),
		ev(base.Add(2*time.Minute), "critical", "System", "Service Control Manager", 7031, "The Print Spooler service terminated unexpectedly.", 4),
		ev(base.Add(3*time.Minute), "error", "Application", "Application Error", 1000, "Faulting application foo.exe, version 1.0.0.0", 5),
		ev(base.Add(4*time.Minute), "error", "Application", "Application Error", 1000, "Faulting application bar.exe, version 2.0.0.0", 6),
	}
	clusters := BuildClusters(events)
	if len(clusters) != 4 {
		t.Fatalf("clusters = %d, want 4: %+v", len(clusters), clusters)
	}
	// Sorted by severity, then count.
	if clusters[0].Provider != "Service Control Manager" || clusters[0].Level != "critical" || clusters[0].Count != 2 {
		t.Errorf("cluster[0] = %+v", clusters[0])
	}
	if clusters[1].Provider != "Microsoft-Windows-Kernel-Power" || clusters[1].Count != 2 {
		t.Errorf("cluster[1] = %+v", clusters[1])
	}
	if clusters[0].First != base.Add(1*time.Minute) || clusters[0].Last != base.Add(2*time.Minute) {
		t.Errorf("cluster[0] first/last = %v/%v", clusters[0].First, clusters[0].Last)
	}
	if clusters[0].Example.RecordID != 4 {
		t.Errorf("example should be the most severe event (record 4), got %d", clusters[0].Example.RecordID)
	}
	// Kernel-Power events with different numbers merge into one cluster.
	if len(clusters[1].Channels) != 1 || clusters[1].Channels[0] != "System" {
		t.Errorf("channels = %v", clusters[1].Channels)
	}
	if clusters[2].Count != 1 || clusters[3].Count != 1 {
		t.Errorf("expected two single-event clusters, got %+v / %+v", clusters[2], clusters[3])
	}
}

func TestSignalLabel(t *testing.T) {
	cases := []struct {
		provider string
		id       int
		want     bool
	}{
		{"Microsoft-Windows-Kernel-Power", 41, true},
		{"EventLog", 6008, true},
		{"EventLog", 6005, true},
		{"Microsoft-Windows-Eventlog", 6006, true},
		{"Service Control Manager", 7031, true},
		{"Service Control Manager", 7034, true},
		{"Service Control Manager", 7036, false},
		{"Application Error", 1000, true},
		{".NET Runtime", 1026, true},
		{"Microsoft-Windows-WHEA-Logger", 17, true},
		{"Ntfs", 55, true},
		{"Disk", 7, true},
		{"BugCheck", 1001, true},
		{"Some Random Provider", 1, false},
	}
	for _, tc := range cases {
		_, got := SignalLabel(model.Event{Provider: tc.provider, EventID: tc.id})
		if got != tc.want {
			t.Errorf("SignalLabel(%s, %d) = %v, want %v", tc.provider, tc.id, got, tc.want)
		}
	}
}

func TestBuildDigest(t *testing.T) {
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	in := Input{
		Host:             "HOST1",
		User:             `DOM\alice`,
		Elevated:         false,
		OSDescription:    "Windows 11 Pro, build 26300.1, amd64",
		Since:            base.Add(-72 * time.Hour),
		Until:            base,
		Days:             3,
		RedactionSummary: "secret patterns scrubbed (2 replacements)",
		Events: []model.Event{
			ev(base, "error", "System", "Microsoft-Windows-Kernel-Power", 41, "The system has rebooted without cleanly shutting down first. 0x1", 1),
			ev(base.Add(time.Minute), "critical", "System", "Service Control Manager", 7031, "The Print Spooler service terminated unexpectedly.", 2),
		},
		Channels: []ChannelSummary{
			{Name: "System", Kind: "live", Status: "ok", Events: 2},
			{Name: "Security", Kind: "live", Status: "skipped", Note: "access denied — needs administrator"},
			{Name: "Broken/Operational", Kind: "live", Status: "error", Note: "boom"},
		},
		Artifacts: []logfiles.Artifact{
			{
				ID: "logs/wer/Report.wer", Title: "WER report", Priority: 1, Status: "included",
				OriginalPath: `C:\ProgramData\x\Report.wer`, OriginalSize: 100, IncludedBytes: 50,
				Encoding: "utf-16le", Lines: 10, ErrorLines: 0,
			},
			{
				ID: "logs/cbs/CBS.log", Title: "Component-Based Servicing (CBS)", Priority: 25, Status: "included",
				OriginalPath: `C:\Windows\Logs\CBS\CBS.log`, OriginalSize: 8192, IncludedBytes: 4096, Truncated: true,
				Encoding: "utf-8", Lines: 100, ErrorLines: 3, Hits: []string{"Failed to do thing", "Access denied"},
			},
			{
				ID: "logs/crash/x.dmp", Title: "Minidump", Priority: 5, Status: "presence", Kind: "presence",
				OriginalPath: `C:\Windows\Minidump\x.dmp`, OriginalSize: 1024, Note: "Kernel crash dump",
			},
			{
				ID: "logs/app/0001.log", Title: "App", Priority: 300, Status: "binary", Kind: "text",
				OriginalPath: `C:\x\0001.log`, Note: "binary content — not treated as text",
			},
		},
	}
	out := Build(in)
	for _, want := range []string{
		"# logprep digest — HOST1",
		"**Computer:** HOST1 (Windows 11 Pro, build 26300.1, amd64)",
		"standard user (not elevated)",
		"(3 days)",
		"## Notable signals",
		"Unexpected shutdown (Kernel-Power 41)",
		"Service crashed (SCM 7031)",
		"### 1. CRITICAL — Service Control Manager (Event ID 7031) — 1 event",
		"### 2. ERROR — Microsoft-Windows-Kernel-Power (Event ID 41) — 1 event",
		"## Event counts by channel",
		"| System | 1 | 1 | 0 | 0 | 2 |",
		"## Channels not collected",
		"| Security | skipped | access denied — needs administrator |",
		"| Broken/Operational | error | boom |",
		"**Privilege gap:** 1 channel(s) need administrator rights",
		"Failed to do thing",
		"showing last 4.0 KiB",
		"## Binary / presence-only artifacts",
		"Kernel crash dump",
		"## Log files not included",
		"BINARY (binary content — not treated as text)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("digest missing %q\n----\n%s", want, out)
		}
	}
	// Error-containing file must be highlighted before the quiet file.
	iErr := strings.Index(out, "### `logs/cbs/CBS.log`")
	iQuiet := strings.Index(out, "### `logs/wer/Report.wer`")
	if iErr < 0 || iQuiet < 0 || iErr > iQuiet {
		t.Errorf("highlights not ordered error-first (cbs=%d wer=%d)", iErr, iQuiet)
	}
}

func TestBuildDigestEmpty(t *testing.T) {
	out := Build(Input{Host: "H", Days: 1})
	for _, want := range []string{
		"# logprep digest — H",
		"**Event Log:** not collected in this run",
		"No known crash, reboot, service-failure, disk, NTFS or WHEA signatures matched",
		"## Event clusters",
		"No events were collected.",
		"No text log files were included.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("empty digest missing %q\n----\n%s", want, out)
		}
	}
}
