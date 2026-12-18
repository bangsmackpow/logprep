//go:build windows

package logfiles

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var errMissingEnv = errors.New("environment variable not set")

// bundleDirRe matches logprep's own bundle folders: lp-<host>-<YYMMDD>-<HHMMSS>(-N).
var bundleDirRe = regexp.MustCompile(`^lp-[a-z0-9._-]+-\d{6}-\d{6}(-\d+)?$`)

var envVarRe = regexp.MustCompile(`%([A-Za-z0-9_() ]+)%`)

// expandEnvPattern expands %VAR% references and cleans the path. Returns
// errMissingEnv if a referenced variable is not set.
func expandEnvPattern(pattern string) (string, error) {
	missing := ""
	out := envVarRe.ReplaceAllStringFunc(pattern, func(m string) string {
		name := m[1 : len(m)-1]
		v, ok := os.LookupEnv(name)
		if !ok || v == "" {
			if missing == "" {
				missing = name
			}
			return m
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("%w: %%%s%%", errMissingEnv, missing)
	}
	return filepath.Clean(out), nil
}

// splitPattern splits an absolute cleaned pattern into its volume root and
// path segments.
func splitPattern(pattern string) (string, []string) {
	vol := filepath.VolumeName(pattern)
	rest := strings.TrimLeft(pattern[len(vol):], `\/`)
	rest = strings.ReplaceAll(rest, "/", `\`)
	var segs []string
	for _, s := range strings.Split(rest, `\`) {
		if s != "" {
			segs = append(segs, s)
		}
	}
	base := vol + `\`
	if vol == "" {
		base = `\`
	}
	return base, segs
}

func hasMeta(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

var segRegexCache sync.Map

// matchSegCI matches a single path segment glob (case-insensitive, * and ?).
func matchSegCI(glob, name string) bool {
	if !hasMeta(glob) {
		return strings.EqualFold(glob, name)
	}
	var re *regexp.Regexp
	if v, ok := segRegexCache.Load(glob); ok {
		re = v.(*regexp.Regexp)
	} else {
		var b strings.Builder
		b.WriteString("(?i)^")
		for _, r := range glob {
			switch r {
			case '*':
				b.WriteString(".*")
			case '?':
				b.WriteString(".")
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		b.WriteString("$")
		compiled, err := regexp.Compile(b.String())
		if err != nil {
			return false
		}
		segRegexCache.Store(glob, compiled)
		re = compiled
	}
	return re.MatchString(name)
}

// skipDirNames are directory names never descended into by ** walks and scans.
var skipDirNames = map[string]bool{
	"winsxs":                    true,
	"installer":                 true,
	"driverstore":               true,
	"$recycle.bin":              true,
	"system volume information": true,
	"node_modules":              true,
	".git":                      true,
	"cache":                     true,
	"caches":                    true,
	"code cache":                true,
	"gpucache":                  true,
	"dawncache":                 true,
	"dawngraphitecache":         true,
	"grshadercache":             true,
	"shadercache":               true,
	"package cache":             true,
	"packages":                  true,
	"assembly":                  true,
	"servicing":                 true,
	"microsoft.net":             true,
	"windowsapps":               true,
	"apprepository":             true,
	"webcache":                  true,
	"inetcache":                 true,
	"temporary internet files":  true,
	// Browser storage databases use *.log file names for binary LevelDB logs.
	"indexeddb":                true,
	"leveldb":                  true,
	"local storage":            true,
	"session storage":          true,
	"service worker":           true,
	"local extension settings": true,
	"sync data":                true,
	"shared_proto_db":          true,
	"blob_storage":             true,
	"databases":                true,
}

func skipDirName(name string) bool {
	l := strings.ToLower(name)
	if skipDirNames[l] {
		return true
	}
	return strings.HasSuffix(l, ".leveldb")
}

// skipDirPath applies skipDirName plus whole-tree skips for browser profile
// storage (huge, binary, and not log files).
func skipDirPath(p, name string) bool {
	if skipDirName(name) {
		return true
	}
	// Never re-ingest previously produced logprep bundles.
	lname := strings.ToLower(name)
	if strings.HasPrefix(lname, "logprep-") || bundleDirRe.MatchString(lname) {
		return true
	}
	lp := strings.ToLower(filepath.ToSlash(p))
	for _, suffix := range []string{
		"/google/chrome/user data",
		"/microsoft/edge/user data",
		"/bravesoftware/brave-browser/user data",
		"/mozilla/firefox/profiles",
	} {
		if strings.HasSuffix(lp, suffix) {
			return true
		}
	}
	return false
}

// patternRoot returns the static directory prefix of a (cleaned) pattern,
// used to compute bundle-relative artifact paths.
func patternRoot(pattern string) string {
	if !hasMeta(pattern) {
		return filepath.Dir(pattern)
	}
	base, segs := splitPattern(pattern)
	var static []string
	for _, s := range segs {
		if s == "**" || hasMeta(s) {
			break
		}
		static = append(static, s)
	}
	if len(static) == 0 {
		return base
	}
	return filepath.Join(append([]string{base}, static...)...)
}

// globExpand expands a pattern (supporting **, *, ? case-insensitively) into
// existing regular file paths. Walk-heavy ** patterns skip excluded dirs.
func globExpand(pattern string) []string {
	base, segs := splitPattern(pattern)
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		p = filepath.Clean(p)
		key := strings.ToLower(p)
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}

	var rec func(dir string, segs []string)
	rec = func(dir string, segs []string) {
		if len(segs) == 0 {
			if fi, err := os.Stat(dir); err == nil && fi.Mode().IsRegular() {
				add(dir)
			}
			return
		}
		seg := segs[0]
		rest := segs[1:]

		if seg == "**" {
			_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.IsDir() {
					if p != dir {
						if skipDirPath(p, d.Name()) || isReparse(p) {
							return fs.SkipDir
						}
					}
					if len(rest) == 0 {
						return nil
					}
					rec(p, rest)
					return nil
				}
				if len(rest) == 0 && d.Type().IsRegular() {
					add(p)
				}
				return nil
			})
			return
		}

		if !hasMeta(seg) {
			next := filepath.Join(dir, seg)
			if len(rest) == 0 {
				if fi, err := os.Stat(next); err == nil && fi.Mode().IsRegular() {
					add(next)
				}
				return
			}
			if fi, err := os.Stat(next); err == nil && fi.IsDir() {
				rec(next, rest)
			}
			return
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if !matchSegCI(seg, name) {
				continue
			}
			next := filepath.Join(dir, name)
			if len(rest) == 0 {
				if e.Type().IsRegular() {
					add(next)
				} else if e.Type()&os.ModeSymlink != 0 {
					if fi, err := os.Stat(next); err == nil && fi.Mode().IsRegular() {
						add(next)
					}
				}
				continue
			}
			if e.IsDir() {
				rec(next, rest)
			}
		}
	}
	rec(base, segs)
	return out
}

// isReparse reports whether path is a symlink/junction/reparse point.
func isReparse(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return true
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	return isReparseAttr(fi)
}

// normalizeSlug makes a lowercase identifier safe for file names.
func normalizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// sanitizeSegment makes a single path segment safe for the bundle.
func sanitizeSegment(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 32 || r == 127:
			continue
		case strings.ContainsRune(`<>:"|?*`, r) || r == '\\' || r == '/':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), ". ")
	if out == "" || out == "." || out == ".." {
		return "_"
	}
	return out
}
