package model

import (
	"strings"
	"testing"
	"time"
)

func TestOneLine(t *testing.T) {
	in := "  line1\r\n\t line2   line3\nline4  "
	got := OneLine(in, 0)
	want := "line1 line2 line3 line4"
	if got != want {
		t.Fatalf("OneLine = %q, want %q", got, want)
	}
	if got := OneLine("abcdefghij", 4); got != "abcd…" {
		t.Fatalf("OneLine truncate = %q", got)
	}
	if got := OneLine("", 10); got != "" {
		t.Fatalf("OneLine empty = %q", got)
	}
}

func TestTimelineLine(t *testing.T) {
	loc := time.FixedZone("TST", -6*3600)
	when := time.Date(2026, 12, 18, 10, 2, 11, 123000000, loc)
	// TimelineLine renders in time.Local; build the expected string from the
	// same instant so the test is independent of the machine's timezone.
	wantTS := when.Local().Format("2006-01-02T15:04:05.000-07:00")
	e := Event{
		When:     when,
		Channel:  "System",
		Level:    "error",
		Provider: "Service Control Manager",
		EventID:  7031,
		Message:  "The Print Spooler service terminated\r\nunexpectedly.",
	}
	got := e.TimelineLine()
	want := wantTS + " | ERROR | System | Service Control Manager (7031) | The Print Spooler service terminated unexpectedly."
	if got != want {
		t.Fatalf("TimelineLine = %q, want %q", got, want)
	}
	e.Message = "   "
	if line := e.TimelineLine(); !strings.HasSuffix(line, "| (no message text)") {
		t.Fatalf("empty message line = %q", line)
	}
}

func TestLevelHelpers(t *testing.T) {
	cases := map[int]string{1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose", 0: "info", 99: "info"}
	for v, want := range cases {
		if got := LevelName(v); got != want {
			t.Errorf("LevelName(%d) = %q, want %q", v, got, want)
		}
	}
	if LevelRank("critical") >= LevelRank("error") || LevelRank("error") >= LevelRank("warning") || LevelRank("warning") >= LevelRank("info") {
		t.Fatal("LevelRank is not ordered by severity")
	}
}
