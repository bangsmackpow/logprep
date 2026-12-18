package collector

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ParseTimeArg parses a user-supplied timestamp. dateOnly is true when the
// input was a bare date (YYYY-MM-DD).
func ParseTimeArg(s string) (t time.Time, dateOnly bool, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, false, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02T15:04", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, false, nil
		}
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t, true, nil
	}
	return time.Time{}, false, fmt.Errorf("cannot parse time %q (use RFC3339 like 2026-12-18T14:00:00-06:00, \"2026-12-18 14:00\", or 2026-12-18)", s)
}

// ParseLevels parses a comma-separated level list. "all" or an empty string
// returns (nil, nil), meaning all levels.
func ParseLevels(s string) ([]int, error) {
	return ParseLevelsList(strings.Split(s, ","))
}

// ParseLevelsList parses a list of level names. An empty list returns
// (nil, nil), meaning all levels.
func ParseLevelsList(list []string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, tok := range list {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" {
			continue
		}
		if tok == "all" {
			return nil, nil
		}
		var lvl int
		switch tok {
		case "critical", "crit":
			lvl = 1
		case "error", "err":
			lvl = 2
		case "warning", "warn":
			lvl = 3
		case "info", "information":
			lvl = 4
		case "verbose":
			lvl = 5
		default:
			return nil, fmt.Errorf("unknown level %q (use critical, error, warning, info, verbose, or all)", tok)
		}
		if !seen[lvl] {
			seen[lvl] = true
			out = append(out, lvl)
		}
	}
	sort.Ints(out)
	return out, nil
}

// SplitList splits s on any of the separator runes, trimming whitespace and
// dropping empty items.
func SplitList(s string, seps string) []string {
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return strings.ContainsRune(seps, r)
	})
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
