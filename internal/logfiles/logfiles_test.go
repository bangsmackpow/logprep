//go:build windows

package logfiles

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func baseNames(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, strings.ToLower(filepath.Base(p)))
	}
	sort.Strings(out)
	return out
}

func utf16LEBytes(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}

func utf16BEBytes(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r>>8), byte(r))
	}
	return b
}

func TestDecodeText(t *testing.T) {
	// UTF-16LE with BOM, CRLF normalization.
	b := append([]byte{0xFF, 0xFE}, utf16LEBytes("Hello\r\nWorld")...)
	if got, enc := DecodeText(b); got != "Hello\nWorld" || enc != "utf-16le" {
		t.Errorf("utf-16le BOM: got %q (%s)", got, enc)
	}
	// UTF-16BE with BOM.
	b = append([]byte{0xFE, 0xFF}, utf16BEBytes("Hello\r\nWorld")...)
	if got, enc := DecodeText(b); got != "Hello\nWorld" || enc != "utf-16be" {
		t.Errorf("utf-16be BOM: got %q (%s)", got, enc)
	}
	// UTF-16LE without BOM (heuristic).
	b = utf16LEBytes("Plain log line 12345\r\nsecond line here\r\n")
	if got, enc := DecodeText(b); got != "Plain log line 12345\nsecond line here\n" || enc != "utf-16le" {
		t.Errorf("utf-16le no BOM: got %q (%s)", got, enc)
	}
	// UTF-16BE without BOM.
	b = utf16BEBytes("Plain log line 12345\r\nsecond line here\r\n")
	if got, enc := DecodeText(b); enc != "utf-16be" || !strings.HasPrefix(got, "Plain log line") {
		t.Errorf("utf-16be no BOM: got %q (%s)", got, enc)
	}
	// UTF-8 with BOM.
	if got, enc := DecodeText([]byte("\xEF\xBB\xBFabc\r\ndef")); got != "abc\ndef" || enc != "utf-8-bom" {
		t.Errorf("utf-8 BOM: got %q (%s)", got, enc)
	}
	// Invalid UTF-8 replaced, CR normalized.
	if got, enc := DecodeText([]byte{'a', 0xFF, 'b', '\r', 'c'}); got != "a\uFFFDb\nc" || enc != "utf-8" {
		t.Errorf("utf-8 lossy: got %q (%s)", got, enc)
	}
}

func TestLooksBinary(t *testing.T) {
	if looksBinary([]byte("plain text log\r\n")) {
		t.Error("plain text flagged as binary")
	}
	if looksBinary(append([]byte{0xFF, 0xFE}, utf16LEBytes("Hi there")...)) {
		t.Error("UTF-16 BOM text flagged as binary")
	}
	if looksBinary([]byte{'H', 0, 'e', 0, 'l', 0, 'l', 0, 'o', 0, '!', 0}) {
		t.Error("UTF-16LE without BOM flagged as binary")
	}
	bin := []byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13}
	if !looksBinary(bin) {
		t.Error("binary data not flagged")
	}
}

func TestExpandEnvPattern(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LOGPREP_TEST_ROOT", root)
	got, err := expandEnvPattern(`%LOGPREP_TEST_ROOT%\Logs\CBS\CBS.log`)
	want := filepath.Join(root, "Logs", "CBS", "CBS.log")
	if err != nil || got != want {
		t.Fatalf("expandEnvPattern = %q, %v; want %q", got, err, want)
	}
	if _, err := expandEnvPattern(`%LOGPREP_NO_SUCH_VAR_XYZ%\foo`); !errors.Is(err, errMissingEnv) {
		t.Fatalf("expected errMissingEnv, got %v", err)
	}
}

func TestPatternRoot(t *testing.T) {
	root := t.TempDir()
	cases := map[string]string{
		filepath.Join(root, "Logs", "CBS", "CbsPersist_*.log"): filepath.Join(root, "Logs", "CBS"),
		filepath.Join(root, "Logs", "CBS", "CBS.log"):          filepath.Join(root, "Logs", "CBS"),
		filepath.Join(root, "AppData", "**", "*.log"):          filepath.Join(root, "AppData"),
	}
	for pattern, want := range cases {
		if got := patternRoot(pattern); got != want {
			t.Errorf("patternRoot(%q) = %q, want %q", pattern, got, want)
		}
	}
}

func TestGlobExpand(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "Logs", "CBS", "CBS.log"), []byte("cbs"), time.Time{})
	writeTestFile(t, filepath.Join(root, "Logs", "CBS", "CbsPersist_123.log"), []byte("cbsp"), time.Time{})
	writeTestFile(t, filepath.Join(root, "Logs", "DISM", "dism.log"), []byte("dism"), time.Time{})
	writeTestFile(t, filepath.Join(root, "Logs", "Cache", "skip.log"), []byte("skip"), time.Time{})
	writeTestFile(t, filepath.Join(root, "Logs", "Sub", "deep", "notes.txt"), []byte("notes"), time.Time{})
	writeTestFile(t, filepath.Join(root, "AppData", "Roaming", "MyApp", "a.log"), []byte("a"), time.Time{})
	writeTestFile(t, filepath.Join(root, "AppData", "Roaming", "MyApp", "IndexedDB", "https_x.indexeddb.leveldb", "000001.log"), []byte("bin"), time.Time{})
	writeTestFile(t, filepath.Join(root, "AppData", "Roaming", "logprep-old", "x.log"), []byte("old"), time.Time{})
	writeTestFile(t, filepath.Join(root, "AppData", "Roaming", "lp-HOST1-261218-114411", "logs", "appdata", "old-bundle.log"), []byte("old bundle"), time.Time{})
	writeTestFile(t, filepath.Join(root, "AppData", "Roaming", "App2", "B.LOG"), []byte("B"), time.Time{})

	// Literal path is case-insensitive on Windows.
	got := globExpand(filepath.Join(root, "logs", "cbs", "cbs.log"))
	if len(got) != 1 || !strings.EqualFold(filepath.Base(got[0]), "CBS.log") {
		t.Errorf("literal case-insensitive glob = %v", got)
	}
	// Wildcard segment match is case-insensitive.
	got = globExpand(filepath.Join(root, "Logs", "CBS", "cbspersist_*.log"))
	if len(got) != 1 || filepath.Base(got[0]) != "CbsPersist_123.log" {
		t.Errorf("wildcard glob = %v", got)
	}
	// ** walk skips excluded dirs (Cache).
	got = globExpand(filepath.Join(root, "Logs", "**", "*.log"))
	want := []string{"cbs.log", "cbspersist_123.log", "dism.log"}
	if names := baseNames(got); !reflect.DeepEqual(names, want) {
		t.Errorf("Logs ** = %v, want %v", names, want)
	}
	// ** walk skips browser storage (*.leveldb), previous logprep bundles,
	// and matches uppercase extensions.
	got = globExpand(filepath.Join(root, "AppData", "**", "*.log"))
	want = []string{"a.log", "b.log"}
	if names := baseNames(got); !reflect.DeepEqual(names, want) {
		t.Errorf("AppData ** = %v, want %v", names, want)
	}
	if got := globExpand(filepath.Join(root, "Logs", "CBS", "*.nomatch")); len(got) != 0 {
		t.Errorf("expected no matches, got %v", got)
	}
}

func TestDiscover(t *testing.T) {
	root := t.TempDir()
	t.Setenv("LOGPREP_TEST_ROOT", root)
	now := time.Now()
	recent := now.Add(-1 * time.Hour)
	old := now.Add(-96 * time.Hour)
	since := now.Add(-48 * time.Hour)
	until := now.Add(time.Minute)

	writeTestFile(t, filepath.Join(root, "Logs", "CBS", "CBS.log"), []byte("cbs"), recent)
	writeTestFile(t, filepath.Join(root, "Logs", "CBS", "CbsPersist_1.log"), []byte("cbsp"), recent)
	writeTestFile(t, filepath.Join(root, "Logs", "Old", "stale.log"), []byte("stale"), old)
	writeTestFile(t, filepath.Join(root, "AppData", "Roaming", "App", "a.log"), []byte("a"), recent)
	writeTestFile(t, filepath.Join(root, "Scan", "me", "err.log"), []byte("err"), recent)
	writeTestFile(t, filepath.Join(root, "Scan", "me", "old.log"), []byte("old"), old)
	writeTestFile(t, filepath.Join(root, "Scan", "me", "notes.txt"), []byte("notes"), recent)

	cands, notes := Discover(DiscoverOptions{
		Since: since,
		Until: until,
		Catalog: []CatalogEntry{
			{Name: "logs-all", Code: "wlogs", Pattern: `%LOGPREP_TEST_ROOT%\Logs\**\*.log`, Priority: 20},
			{Name: "cbs-specific", Code: "cbs", Pattern: `%LOGPREP_TEST_ROOT%\Logs\CBS\CBS.log`, Priority: 5},
			{Name: "appdata", Code: "app", Pattern: `%LOGPREP_TEST_ROOT%\AppData\**\*.log`, Priority: 100},
		},
		ScanRoots:      []string{filepath.Join(root, "Scan")},
		ScanExtensions: []string{"log"},
	})
	if len(notes) != 0 {
		t.Errorf("unexpected notes: %v", notes)
	}
	var gotIDs []string
	for _, c := range cands {
		gotIDs = append(gotIDs, c.ID)
	}
	wantIDs := []string{
		"logs/cbs/CBS.log",
		"logs/wlogs/CBS-CbsPersist_1.log",
		"logs/scan-1/me-err.log",
		"logs/app/App-a.log",
	}
	if len(gotIDs) != len(wantIDs) {
		t.Fatalf("candidate IDs = %q\nwant %q", gotIDs, wantIDs)
	}
	for i := range wantIDs {
		if gotIDs[i] != wantIDs[i] {
			t.Fatalf("candidate %d: got %q (len %d) want %q (len %d)", i, gotIDs[i], len(gotIDs[i]), wantIDs[i], len(wantIDs[i]))
		}
	}
	if cands[0].Entry.Name != "cbs-specific" {
		t.Errorf("dedupe should keep the higher-priority entry, got %q", cands[0].Entry.Name)
	}
	if cands[2].Entry.Category != "scan" || !strings.HasSuffix(cands[2].Entry.Title, "Scan") {
		t.Errorf("scan entry = %+v", cands[2].Entry)
	}

	// Missing scan root is reported, not fatal.
	_, notes = Discover(DiscoverOptions{Since: since, Until: until, ScanRoots: []string{filepath.Join(root, "does-not-exist")}})
	if len(notes) != 1 || !strings.Contains(notes[0], "not an accessible directory") {
		t.Errorf("expected missing-scan note, got %v", notes)
	}
}

func TestEntryCode(t *testing.T) {
	cases := []struct {
		entry CatalogEntry
		want  string
	}{
		{CatalogEntry{Name: "localappdata-discovery", Code: "localapp"}, "localapp"},
		{CatalogEntry{Name: "My Weird App Name!"}, "my-weird-a"}, // first 10 chars of slug
		{CatalogEntry{Name: "x", Code: "WayTooLongCodeName"}, "waytoolong"},
		{CatalogEntry{Name: "!!!"}, "logs"},
	}
	for _, tc := range cases {
		if got := entryCode(tc.entry); got != tc.want {
			t.Errorf("entryCode(%+v) = %q, want %q", tc.entry, got, tc.want)
		}
	}
}

func TestBundleArtifactID(t *testing.T) {
	used := map[string]bool{}
	// Simple name: no parent prefix, no hash.
	id := bundleArtifactID("cbs", `CBS.log`, `C:\Windows\Logs\CBS\CBS.log`, used)
	if id != "logs/cbs/CBS.log" {
		t.Errorf("simple id = %q", id)
	}
	// Immediate parent prefixes the stem; generic parents are skipped.
	if id := bundleArtifactID("tmpu", `me\app.log`, `C:\x\app.log`, used); id != "logs/tmpu/me-app.log" {
		t.Errorf("parent prefix id = %q", id)
	}
	if id := bundleArtifactID("scan-1", `logs\app.log`, `C:\x\logs\app.log`, used); id != "logs/scan-1/app.log" {
		t.Errorf("generic parent should be skipped, got %q", id)
	}
	// Different WER report folders stay distinguishable through the parent prefix.
	used2 := map[string]bool{}
	first := bundleArtifactID("wer-pd", `AppCrash_foo\Report.wer`, `C:\WER\AppCrash_foo\Report.wer`, used2)
	second := bundleArtifactID("wer-pd", `AppCrash_bar\Report.wer`, `C:\WER\AppCrash_bar\Report.wer`, used2)
	if first != "logs/wer-pd/AppCrash_foo-Report.wer" || second != "logs/wer-pd/AppCrash_bar-Report.wer" {
		t.Errorf("distinct WER ids = %q, %q", first, second)
	}
	// Collisions (here: long parents clipped to the same 44-char stem) get a
	// 6-char hash suffix; the first file keeps the plain clipped name.
	usedHash := map[string]bool{}
	parentA := strings.Repeat("CrashReport_", 5) + "A"
	parentB := strings.Repeat("CrashReport_", 5) + "B"
	c1 := bundleArtifactID("wer-pd", parentA+`\Report.wer`, `C:\WER\`+parentA+`\Report.wer`, usedHash)
	c2 := bundleArtifactID("wer-pd", parentB+`\Report.wer`, `C:\WER\`+parentB+`\Report.wer`, usedHash)
	if c1 == c2 {
		t.Fatalf("clipped collision not resolved: %q", c1)
	}
	if strings.Count(c2, "-") <= strings.Count(c1, "-") || !strings.HasSuffix(c2, ".wer") {
		t.Errorf("second collision id should carry a hash: %q vs %q", c1, c2)
	}
	if len(c1) > len("logs/")+10+1+59 || len(c2) > len("logs/")+10+1+59 {
		t.Errorf("hashed ids too long (%d, %d): %q, %q", len(c1), len(c2), c1, c2)
	}
	// Deterministic: same inputs produce the same IDs in a fresh map.
	usedAgain := map[string]bool{}
	if again := bundleArtifactID("wer-pd", parentA+`\Report.wer`, `C:\WER\`+parentA+`\Report.wer`, usedAgain); again != c1 {
		t.Errorf("non-deterministic id: %q vs %q", again, c1)
	}
	// Very long names are clipped to keep bundle-relative paths short.
	longRel := strings.Repeat("VeryLongDirectoryName_", 4) + `\` + strings.Repeat("long_file_name_", 4) + ".log"
	used3 := map[string]bool{}
	id = bundleArtifactID("localapp", longRel, `C:\x\`+longRel, used3)
	if len(id) > len("logs/")+10+1+59 {
		t.Errorf("long id has %d chars: %q", len(id), id)
	}
	if strings.Contains(id, "…") || !strings.HasSuffix(id, ".log") || !strings.HasPrefix(id, "logs/localapp/") {
		t.Errorf("long id malformed: %q", id)
	}
	// Same name in the same source, long enough to collide after clipping.
	used4 := map[string]bool{}
	a := bundleArtifactID("x", strings.Repeat("a", 60)+"-one.log", `C:\1\`+strings.Repeat("a", 60)+"-one.log", used4)
	b := bundleArtifactID("x", strings.Repeat("a", 60)+"-two.log", `C:\2\`+strings.Repeat("a", 60)+"-two.log", used4)
	if a == b {
		t.Errorf("clipped names collided: %q", a)
	}
	if len(a) > 59+len("logs/x/") || len(b) > 59+len("logs/x/") {
		t.Errorf("ids too long: %q (%d), %q (%d)", a, len(a), b, len(b))
	}
}

func TestSkipDirPath(t *testing.T) {
	if !skipDirPath(`C:\Users\bob\AppData\Local\lp-HOST1-261218-114411`, "lp-HOST1-261218-114411") {
		t.Error("new bundle folder should be skipped")
	}
	if !skipDirPath(`C:\Users\bob\AppData\Local\logprep-OLD`, "logprep-OLD") {
		t.Error("legacy bundle folder should be skipped")
	}
	if skipDirPath(`C:\Users\bob\AppData\Local\lp-data`, "lp-data") {
		t.Error("unrelated lp-data folder should not be skipped")
	}
	if !skipDirPath(`C:\Users\bob\AppData\Local\Google\Chrome\User Data`, "User Data") {
		t.Error("Chrome User Data should be skipped")
	}
}

func TestReadArtifactPlain(t *testing.T) {
	dir := t.TempDir()
	// Small text file with CRLF and redaction hook.
	small := filepath.Join(dir, "small.log")
	writeTestFile(t, small, []byte("line1\r\nline2 secret=abc\r\n"), time.Time{})
	c, err := ReadArtifact(small, 1024, func(s string) string { return strings.ReplaceAll(s, "abc", "[X]") })
	if err != nil {
		t.Fatal(err)
	}
	if c.Text != "line1\nline2 secret=[X]\n" || c.Encoding != "utf-8" || c.Truncated || c.Empty || c.Binary {
		t.Errorf("small read = %+v", c)
	}

	// Large file: only the tail is kept, starting on a line boundary.
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "line-%03d payload\n", i)
	}
	big := filepath.Join(dir, "big.log")
	writeTestFile(t, big, []byte(sb.String()), time.Time{})
	c, err = ReadArtifact(big, 100, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Truncated || !strings.HasSuffix(c.Text, "line-199 payload\n") {
		t.Fatalf("big read truncated=%v tail=%q", c.Truncated, c.Text[len(c.Text)-40:])
	}
	if strings.Contains(c.Text, "line-000") {
		t.Error("big read kept the start of the file")
	}
	for _, ln := range strings.Split(strings.TrimSuffix(c.Text, "\n"), "\n") {
		if !strings.HasPrefix(ln, "line-") || !strings.HasSuffix(ln, " payload") {
			t.Errorf("partial line in truncated output: %q", ln)
		}
	}

	// Empty file.
	empty := filepath.Join(dir, "empty.log")
	writeTestFile(t, empty, []byte(" \r\n\t"), time.Time{})
	if c, _ = ReadArtifact(empty, 1024, nil); !c.Empty || c.Binary {
		t.Errorf("empty read = %+v", c)
	}

	// Binary file.
	bin := filepath.Join(dir, "binary.log")
	writeTestFile(t, bin, []byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13}, time.Time{})
	if c, _ = ReadArtifact(bin, 1024, nil); !c.Binary || c.Empty {
		t.Errorf("binary read = %+v", c)
	}

	// UTF-16LE BOM file.
	u16 := filepath.Join(dir, "w16.log")
	data := append([]byte{0xFF, 0xFE}, utf16LEBytes("WER report line\r\n")...)
	writeTestFile(t, u16, data, time.Time{})
	if c, _ = ReadArtifact(u16, 1024, nil); c.Encoding != "utf-16le" || c.Text != "WER report line\n" || c.Binary {
		t.Errorf("utf-16 read = %+v", c)
	}

	// Missing file.
	if _, err := ReadArtifact(filepath.Join(dir, "nope.log"), 1024, nil); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestReadArtifactGzip(t *testing.T) {
	dir := t.TempDir()
	gzPath := filepath.Join(dir, "app.log.gz")
	var plain strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&plain, "entry-%04d\n", i)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(plain.String())); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, gzPath, buf.Bytes(), time.Time{})

	c, err := ReadArtifact(gzPath, 300, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Truncated || !strings.HasSuffix(c.Text, "entry-1999\n") || strings.Contains(c.Text, "entry-0000") {
		t.Errorf("gz tail wrong: truncated=%v text=%q", c.Truncated, c.Text)
	}
	if !strings.Contains(c.Note, "gzip") || c.Encoding != "utf-8" {
		t.Errorf("gz meta: note=%q enc=%q", c.Note, c.Encoding)
	}

	c, err = ReadArtifact(gzPath, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Truncated || c.Text != plain.String() {
		t.Errorf("full gz read mismatch: truncated=%v len=%d", c.Truncated, len(c.Text))
	}
}

func TestReadArtifactZip(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "logs.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	add("a.log", "alpha error line\n")
	add("b.bin", string([]byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13}))
	add("sub/c.txt", "charlie\n")
	if _, err := zw.Create("empty/"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, zipPath, buf.Bytes(), time.Time{})

	c, err := ReadArtifact(zipPath, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Truncated || c.SkippedEntries != 1 || c.Encoding != "zip" {
		t.Errorf("zip meta: truncated=%v skipped=%d enc=%q", c.Truncated, c.SkippedEntries, c.Encoding)
	}
	for _, want := range []string{"----- zip entry: a.log -----", "alpha error line", "----- zip entry: sub/c.txt -----", "charlie"} {
		if !strings.Contains(c.Text, want) {
			t.Errorf("zip text missing %q: %q", want, c.Text)
		}
	}
	if strings.Contains(c.Text, "b.bin") {
		t.Errorf("binary zip entry should be skipped: %q", c.Text)
	}

	// Tight budget: first entry truncated, later entries skipped.
	c, err = ReadArtifact(zipPath, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Truncated || c.SkippedEntries != 2 || !strings.Contains(c.Text, "alpha erro") {
		t.Errorf("tight zip read = %+v", c)
	}
}

func TestAnalyzeText(t *testing.T) {
	text := "info ok\nsomething failed here\nERROR: boom\nall fine\nexception thrown\npanic now\n"
	st := AnalyzeText(text, 2)
	if st.Lines != 6 || st.ErrorLines != 4 {
		t.Errorf("stats = %+v", st)
	}
	wantHits := []string{"exception thrown", "panic now"}
	if !reflect.DeepEqual(st.Hits, wantHits) {
		t.Errorf("hits = %v, want %v", st.Hits, wantHits)
	}
	if st := AnalyzeText("", 5); st.Lines != 0 || st.ErrorLines != 0 {
		t.Errorf("empty stats = %+v", st)
	}
}

func TestSlugAndSanitize(t *testing.T) {
	if got := normalizeSlug("My App (x64)!"); got != "my-app-x64" {
		t.Errorf("normalizeSlug = %q", got)
	}
	if got := sanitizeSegment("a:b*c?.log"); got != "a_b_c_.log" {
		t.Errorf("sanitizeSegment = %q", got)
	}
	if got := sanitizeSegment(".."); got != "_" {
		t.Errorf("sanitizeSegment(..) = %q", got)
	}
}
