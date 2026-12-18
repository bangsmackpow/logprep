//go:build windows

package logfiles

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Content is the decoded (and optionally redacted) text of a log artifact.
type Content struct {
	Text           string
	Encoding       string
	Truncated      bool
	Empty          bool
	Binary         bool // content looks like a binary file, not text
	Note           string
	SkippedEntries int
	OriginalText   int64 // uncompressed size for gzip (0 = same as file size)
}

// looksBinary reports whether raw bytes look like a binary file rather than
// text. UTF-16 text (BOM or NUL-pattern heuristic) is not considered binary.
func looksBinary(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	if len(raw) >= 2 {
		if (raw[0] == 0xFF && raw[1] == 0xFE) || (raw[0] == 0xFE && raw[1] == 0xFF) {
			return false
		}
	}
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return false
	}
	if _, ok := guessUTF16(raw); ok {
		return false
	}
	sample := raw
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	bad := 0
	for _, c := range sample {
		if c == 0 || (c < 0x09) || (c >= 0x0E && c < 0x20) || c == 0x7F {
			bad++
		}
	}
	return bad*100 > len(sample)*3 // more than 3% control bytes
}

var textZipExts = map[string]bool{
	"log": true, "txt": true, "out": true, "json": true, "jsonl": true,
	"ndjson": true, "xml": true, "csv": true, "wer": true, "lo_": true,
}

// ReadArtifact reads a log file, keeping at most the last maxBytes of text.
// The returned text is decoded to UTF-8 and redacted if redact is non-nil.
func ReadArtifact(path string, maxBytes int64, redact func(string) string) (Content, error) {
	if maxBytes <= 0 {
		maxBytes = 4 << 20
	}
	fi, err := os.Stat(path)
	if err != nil {
		return Content{}, err
	}
	if fi.IsDir() {
		return Content{}, fmt.Errorf("is a directory")
	}
	lower := strings.ToLower(path)
	var c Content
	switch {
	case strings.HasSuffix(lower, ".gz"):
		c, err = readGzip(path, maxBytes)
	case strings.HasSuffix(lower, ".zip"):
		c, err = readZip(path, maxBytes)
	default:
		c, err = readPlain(path, fi.Size(), maxBytes)
	}
	if err != nil {
		return Content{}, err
	}
	if redact != nil && c.Text != "" {
		c.Text = redact(c.Text)
	}
	return c, nil
}

func readPlain(path string, size, maxBytes int64) (Content, error) {
	f, err := os.Open(path)
	if err != nil {
		return Content{}, err
	}
	defer f.Close()

	var raw []byte
	truncated := false
	if size > maxBytes {
		if _, err := f.Seek(size-maxBytes, io.SeekStart); err != nil {
			return Content{}, err
		}
		raw, err = io.ReadAll(f)
		if err != nil {
			return Content{}, err
		}
		truncated = true
		raw = dropPartialFirstLine(raw)
	} else {
		raw, err = io.ReadAll(f)
		if err != nil {
			return Content{}, err
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Content{Empty: true, Truncated: truncated}, nil
	}
	if looksBinary(raw) {
		return Content{Binary: true, Encoding: "binary", Truncated: truncated, Note: "binary content — not treated as text"}, nil
	}
	text, enc := decodeText(raw)
	if strings.TrimSpace(text) == "" {
		return Content{Empty: true, Truncated: truncated, Encoding: enc}, nil
	}
	return Content{Text: text, Encoding: enc, Truncated: truncated}, nil
}

// dropPartialFirstLine removes the incomplete first line left after seeking
// into the middle of a file.
func dropPartialFirstLine(raw []byte) []byte {
	idx := bytes.IndexByte(raw, '\n')
	if idx < 0 {
		return raw
	}
	if idx >= len(raw)-1 {
		return nil
	}
	return raw[idx+1:]
}

type tailBuffer struct {
	buf   []byte
	max   int
	total int64
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.total += int64(len(p))
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return len(p), nil
	}
	if excess := len(t.buf) + len(p) - t.max; excess > 0 {
		copy(t.buf, t.buf[excess:])
		t.buf = t.buf[:len(t.buf)-excess]
	}
	t.buf = append(t.buf, p...)
	return len(p), nil
}

func readGzip(path string, maxBytes int64) (Content, error) {
	f, err := os.Open(path)
	if err != nil {
		return Content{}, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return Content{}, fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()
	tb := &tailBuffer{max: int(maxBytes)}
	if _, err := io.Copy(tb, gz); err != nil {
		return Content{}, fmt.Errorf("gzip: %w", err)
	}
	truncated := tb.total > maxBytes
	raw := tb.buf
	if truncated {
		raw = dropPartialFirstLine(raw)
	}
	if len(bytes.TrimSpace(raw)) > 0 && looksBinary(raw) {
		return Content{Binary: true, Encoding: "binary", Truncated: truncated, Note: "binary content — not treated as text"}, nil
	}
	c := Content{
		Truncated:    truncated,
		Note:         fmt.Sprintf("gzip-compressed; %d uncompressed bytes", tb.total),
		OriginalText: tb.total,
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		c.Empty = true
		return c, nil
	}
	text, enc := decodeText(raw)
	if strings.TrimSpace(text) == "" {
		c.Empty = true
		c.Encoding = enc
		return c, nil
	}
	c.Text = text
	c.Encoding = enc
	return c, nil
}

func readZip(path string, maxBytes int64) (Content, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return Content{}, fmt.Errorf("zip: %w", err)
	}
	defer zr.Close()

	var b strings.Builder
	remaining := maxBytes
	included := 0
	skipped := 0
	truncated := false

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(f.Name), "."))
		if !textZipExts[ext] {
			skipped++
			continue
		}
		if remaining <= 0 {
			truncated = true
			skipped++
			continue
		}
		rc, err := f.Open()
		if err != nil {
			skipped++
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, remaining))
		rc.Close()
		if rerr != nil {
			skipped++
			continue
		}
		if looksBinary(data) {
			skipped++
			continue
		}
		if f.UncompressedSize64 > uint64(len(data)) {
			truncated = true
		}
		remaining -= int64(len(data))
		text, _ := decodeText(data)
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "----- zip entry: %s -----\n%s\n", f.Name, text)
		included++
	}
	c := Content{
		Truncated:      truncated,
		SkippedEntries: skipped,
		Encoding:       "zip",
	}
	var noteParts []string
	noteParts = append(noteParts, fmt.Sprintf("zip archive: %d text entr%s included", included, plural(included, "y", "ies")))
	if skipped > 0 {
		noteParts = append(noteParts, fmt.Sprintf("%d entr%s skipped (non-text or over size budget)", skipped, plural(skipped, "y", "ies")))
	}
	c.Note = strings.Join(noteParts, "; ")
	if included == 0 {
		c.Empty = true
		return c, nil
	}
	c.Text = strings.TrimRight(b.String(), "\n") + "\n"
	return c, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// DecodeText decodes raw log bytes to UTF-8 text (exported for tests).
func DecodeText(b []byte) (string, string) { return decodeText(b) }

func decodeText(b []byte) (string, string) {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return normalizeNewlines(strings.ToValidUTF8(string(b[3:]), "\uFFFD")), "utf-8-bom"
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16(b[2:], true), "utf-16le"
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return decodeUTF16(b[2:], false), "utf-16be"
	}
	if enc, ok := guessUTF16(b); ok {
		return decodeUTF16(b, enc == "utf-16le"), enc
	}
	text := strings.ToValidUTF8(string(b), "\uFFFD")
	text = strings.ReplaceAll(text, "\x00", "")
	return normalizeNewlines(text), "utf-8"
}

func guessUTF16(b []byte) (string, bool) {
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	if n < 8 {
		return "", false
	}
	var evenZero, oddZero, pairs int
	for i := 0; i+1 < n; i += 2 {
		pairs++
		if b[i] == 0 {
			evenZero++
		}
		if b[i+1] == 0 {
			oddZero++
		}
	}
	if pairs == 0 {
		return "", false
	}
	if oddZero*3 > pairs && evenZero*10 < oddZero {
		return "utf-16le", true
	}
	if evenZero*3 > pairs && oddZero*10 < evenZero {
		return "utf-16be", true
	}
	return "", false
}

func decodeUTF16(b []byte, littleEndian bool) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		if littleEndian {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		} else {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
	}
	s := string(utf16.Decode(u))
	s = strings.ReplaceAll(s, "\x00", "")
	return normalizeNewlines(s)
}

func normalizeNewlines(s string) string {
	if strings.ContainsRune(s, '\r') {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	return s
}

var errorLikeWords = []string{
	"error", "fatal", "critical", "fail", "exception", "panic", "crash",
	"denied", "timeout", "timed out", "timed-out",
}

// isErrorLike is a fast keyword pre-filter for error-like log lines.
func isErrorLike(line string) bool {
	l := strings.ToLower(line)
	for _, w := range errorLikeWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// TextStats summarizes a log artifact for the digest.
type TextStats struct {
	Lines      int
	ErrorLines int
	Hits       []string // last maxHits error-like lines, trimmed
}

// AnalyzeText counts lines and error-like lines in decoded log text.
func AnalyzeText(text string, maxHits int) TextStats {
	var st TextStats
	if text == "" {
		return st
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	st.Lines = len(lines)
	for _, ln := range lines {
		if isErrorLike(ln) {
			st.ErrorLines++
			if maxHits > 0 {
				st.Hits = append(st.Hits, truncateRunes(strings.TrimSpace(ln), 240))
				if len(st.Hits) > maxHits {
					st.Hits = st.Hits[len(st.Hits)-maxHits:]
				}
			}
		}
	}
	return st
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	rs := []rune(s)
	return string(rs[:max]) + "…"
}
