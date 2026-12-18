package collector

import (
	"reflect"
	"testing"
	"time"
)

func TestParseTimeArg(t *testing.T) {
	ts, dateOnly, err := ParseTimeArg("2026-12-18T14:30:00-06:00")
	if err != nil || dateOnly {
		t.Fatalf("RFC3339: ts=%v dateOnly=%v err=%v", ts, dateOnly, err)
	}
	if ts.UTC().Format(time.RFC3339) != "2026-12-18T20:30:00Z" {
		t.Fatalf("RFC3339 parsed wrong: %v", ts)
	}

	ts, dateOnly, err = ParseTimeArg("2026-12-18 14:30")
	if err != nil || dateOnly {
		t.Fatalf("date+time: ts=%v dateOnly=%v err=%v", ts, dateOnly, err)
	}
	want := time.Date(2026, 12, 18, 14, 30, 0, 0, time.Local)
	if !ts.Equal(want) {
		t.Fatalf("date+time = %v, want %v", ts, want)
	}

	ts, dateOnly, err = ParseTimeArg("2026-12-18")
	if err != nil || !dateOnly {
		t.Fatalf("date only: ts=%v dateOnly=%v err=%v", ts, dateOnly, err)
	}
	want = time.Date(2026, 12, 18, 0, 0, 0, 0, time.Local)
	if !ts.Equal(want) {
		t.Fatalf("date only = %v, want %v", ts, want)
	}

	if ts, dateOnly, err = ParseTimeArg("   "); err != nil || dateOnly || !ts.IsZero() {
		t.Fatalf("empty: ts=%v dateOnly=%v err=%v", ts, dateOnly, err)
	}
	if _, _, err = ParseTimeArg("not-a-date"); err == nil {
		t.Fatal("expected error for invalid time")
	}
}

func TestParseLevels(t *testing.T) {
	got, err := ParseLevels("warning, critical,error,crit,warn")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []int{1, 2, 3}) {
		t.Fatalf("levels = %v, want [1 2 3]", got)
	}
	if got, err = ParseLevels("all"); err != nil || got != nil {
		t.Fatalf("all = %v, %v", got, err)
	}
	if got, err = ParseLevels(""); err != nil || got != nil {
		t.Fatalf("empty = %v, %v", got, err)
	}
	if got, err = ParseLevels("info,verbose"); err != nil || !reflect.DeepEqual(got, []int{4, 5}) {
		t.Fatalf("info,verbose = %v, %v", got, err)
	}
	if _, err = ParseLevels("critical,bogus"); err == nil {
		t.Fatal("expected error for unknown level")
	}
	if got, err = ParseLevelsList(nil); err != nil || got != nil {
		t.Fatalf("nil list = %v, %v", got, err)
	}
}

func TestDefaultBundleName(t *testing.T) {
	ts := time.Date(2026, 12, 18, 11, 44, 11, 0, time.Local)
	cases := []struct{ host, want string }{
		{"EE-DIAG-NB-24", "lp-EE-DIAG-NB-24-261218-114411"},
		{"", "lp-win-261218-114411"},
		{"A-VERY-LONG-HOSTNAME-1234567890", "lp-A-VERY-LONG-HOST-261218-114411"},
		{"my host/with:bad*chars", "lp-myhostwithbadcha-261218-114411"},
	}
	for _, tc := range cases {
		if got := DefaultBundleName(tc.host, ts); got != tc.want {
			t.Errorf("DefaultBundleName(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
	if got := DefaultBundleName("PC1", ts); len(got) > 32 {
		t.Errorf("default bundle name too long: %q (%d)", got, len(got))
	}
}

func TestSplitList(t *testing.T) {
	got := SplitList("C:\\a\\logs\r\nD:\\b\\logs, E:\\c;  ; F:\\d", "\r\n,;")
	want := []string{`C:\a\logs`, `D:\b\logs`, `E:\c`, `F:\d`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SplitList = %#v, want %#v", got, want)
	}
	if got := SplitList("  , ; ", ",;"); len(got) != 0 {
		t.Fatalf("expected empty, got %#v", got)
	}
}
