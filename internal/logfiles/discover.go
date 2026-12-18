//go:build windows

package logfiles

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

func isReparseAttr(fi os.FileInfo) bool {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
	}
	return false
}

// DiscoverOptions controls log file discovery.
type DiscoverOptions struct {
	Since, Until    time.Time
	Catalog         []CatalogEntry
	ScanRoots       []string
	ScanExtensions  []string
	ScanPriority    int  // default 85
	IgnoreModWindow bool // include catalog matches regardless of mtime
}

// Candidate is a discovered log file (or presence-only artifact) that is
// eligible for inclusion in the bundle.
type Candidate struct {
	Path    string
	Rel     string
	ID      string // bundle-relative path, e.g. logs/cbs/CBS.log
	Entry   CatalogEntry
	ModTime time.Time
	Size    int64
}

// Discover expands the catalog and scan roots into a de-duplicated,
// priority-ordered list of candidates.
func Discover(opts DiscoverOptions) ([]Candidate, []string) {
	var notes []string
	catalog := make([]CatalogEntry, len(opts.Catalog))
	copy(catalog, opts.Catalog)
	sort.SliceStable(catalog, func(i, j int) bool { return catalog[i].Priority < catalog[j].Priority })

	byPath := map[string]int{}
	var cands []Candidate

	add := func(p string, fi os.FileInfo, entry CatalogEntry, rel string) {
		key := strings.ToLower(filepath.Clean(p))
		cand := Candidate{
			Path:    filepath.Clean(p),
			Rel:     rel,
			Entry:   entry,
			ModTime: fi.ModTime(),
			Size:    fi.Size(),
		}
		if idx, ok := byPath[key]; ok {
			// Keep the more specific (lower priority number) match.
			if entry.Priority < cands[idx].Entry.Priority {
				cands[idx] = cand
			}
			return
		}
		byPath[key] = len(cands)
		cands = append(cands, cand)
	}
	inWindow := func(mt time.Time) bool {
		if opts.IgnoreModWindow {
			return true
		}
		return !mt.Before(opts.Since) && !mt.After(opts.Until)
	}

	for _, entry := range catalog {
		p, err := expandEnvPattern(entry.Pattern)
		if err != nil {
			if !errors.Is(err, errMissingEnv) {
				notes = append(notes, fmt.Sprintf("catalog %q: %v", entry.Name, err))
			}
			continue
		}
		root := patternRoot(p)
		for _, f := range globExpand(p) {
			fi, err := os.Stat(f)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if !inWindow(fi.ModTime()) {
				continue
			}
			rel, err := filepath.Rel(root, f)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				rel = filepath.Base(f)
			}
			add(f, fi, entry, rel)
		}
	}

	// Explicitly scanned folders.
	exts := map[string]bool{}
	for _, e := range opts.ScanExtensions {
		e = strings.ToLower(strings.Trim(strings.TrimSpace(e), "."))
		if e != "" {
			exts[e] = true
		}
	}
	sp := opts.ScanPriority
	if sp == 0 {
		sp = 85
	}
	for i, rootInput := range opts.ScanRoots {
		if strings.TrimSpace(rootInput) == "" {
			continue
		}
		expanded, err := expandEnvPattern(rootInput)
		if err != nil {
			if !errors.Is(err, errMissingEnv) {
				notes = append(notes, fmt.Sprintf("scan root %q: %v", rootInput, err))
			} else {
				notes = append(notes, fmt.Sprintf("scan root %q: %v", rootInput, err))
			}
			continue
		}
		abs, err := filepath.Abs(expanded)
		if err != nil {
			notes = append(notes, fmt.Sprintf("scan root %q: %v", rootInput, err))
			continue
		}
		info, err := os.Stat(abs)
		if err != nil || !info.IsDir() {
			notes = append(notes, fmt.Sprintf("scan root %q is not an accessible directory", rootInput))
			continue
		}
		entry := CatalogEntry{
			Name:     fmt.Sprintf("scan-%d", i+1),
			Title:    "Scanned folder: " + abs,
			Category: "scan",
			Pattern:  abs,
			Priority: sp,
			Note:     "Explicitly scanned folder",
		}
		_ = filepath.WalkDir(abs, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.IsDir() {
				if p != abs && (skipDirPath(p, d.Name()) || isReparse(p)) {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			ext := strings.TrimPrefix(filepath.Ext(lower), ".")
			if !exts[ext] && !strings.Contains(lower, ".log.") {
				return nil
			}
			finfo, err := d.Info()
			if err != nil || !finfo.Mode().IsRegular() || !inWindow(finfo.ModTime()) {
				return nil
			}
			rel, err := filepath.Rel(abs, p)
			if err != nil {
				rel = filepath.Base(p)
			}
			add(p, finfo, entry, rel)
			return nil
		})
	}

	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.Entry.Priority != b.Entry.Priority {
			return a.Entry.Priority < b.Entry.Priority
		}
		if !a.ModTime.Equal(b.ModTime) {
			return a.ModTime.After(b.ModTime)
		}
		return a.Path < b.Path
	})

	// Assign short, unique bundle-relative IDs (keeps ZIP extraction paths
	// well below the Windows MAX_PATH limit).
	used := map[string]bool{}
	for i := range cands {
		code := entryCode(cands[i].Entry)
		cands[i].ID = bundleArtifactID(code, cands[i].Rel, cands[i].Path, used)
	}
	return cands, notes
}

// entryCode returns a short folder name (<= 10 chars) under logs/.
func entryCode(e CatalogEntry) string {
	c := normalizeSlug(e.Code)
	if c == "" {
		c = normalizeSlug(e.Name)
	}
	if rs := []rune(c); len(rs) > 10 {
		c = strings.Trim(string(rs[:10]), "-")
	}
	if c == "" {
		c = "logs"
	}
	return c
}

// clipRunes truncates s to at most max runes without adding an ellipsis.
func clipRunes(s string, max int) string {
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max])
}

// shortHash returns 6 hex characters derived from the original path.
func shortHash(p string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(p))))
	return hex.EncodeToString(sum[:3])
}

// bundleArtifactID builds a short, unique, bundle-relative path of the form
// logs/<code>/<stem>[-<hash>]<ext>. The relative path is at most ~75 chars:
//
//	logs/ (6) + code (<=10) + / (1) + stem (<=44) + "-" + hash (6) + ext (<=8)
//
// The immediate parent folder is prefixed to the stem when it is meaningful
// (e.g. a WER report folder), and a short hash of the original path breaks
// ties between identical names from different folders.
func bundleArtifactID(code, rel, fullPath string, used map[string]bool) string {
	var segs []string
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		segs = append(segs, sanitizeSegment(seg))
	}
	if len(segs) == 0 {
		segs = []string{sanitizeSegment(filepath.Base(fullPath))}
	}
	last := segs[len(segs)-1]
	ext := path.Ext(last)
	stem := strings.TrimSuffix(last, ext)
	if len(ext) < 2 || len(ext) > 8 {
		stem = last
		ext = ""
	}
	if len(segs) >= 2 {
		parent := segs[len(segs)-2]
		switch strings.ToLower(parent) {
		case "", "log", "logs", "diagnostics", "temp", "tmp":
			// generic folder name — not worth the characters
		default:
			if !strings.EqualFold(parent, stem) {
				stem = parent + "-" + stem
			}
		}
	}
	stem = clipRunes(strings.Trim(stem, "-_. "), 44)
	if stem == "" {
		stem = "log"
	}
	dir := "logs/" + code + "/"
	id := dir + stem + ext
	if used[strings.ToLower(id)] {
		h := shortHash(fullPath)
		hstem := clipRunes(stem, 37)
		id = dir + hstem + "-" + h + ext
		for n := 2; used[strings.ToLower(id)]; n++ {
			id = fmt.Sprintf("%s%s-%s-%d%s", dir, hstem, h, n, ext)
		}
	}
	used[strings.ToLower(id)] = true
	return id
}
