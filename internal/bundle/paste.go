package bundle

import "strings"

// Section is a named block of text fed into the paste packer.
type Section struct {
	Name string
	Text string
}

// BuildPastePacks splits sections into at most maxPacks text chunks of at
// most maxBytes each, splitting on line boundaries where possible. fully[i]
// reports whether section i was written completely before the pack cap.
func BuildPastePacks(sections []Section, maxBytes int, maxPacks int) (packs []string, fully []bool, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = 100000
	}
	if maxPacks <= 0 {
		maxPacks = 20
	}
	fully = make([]bool, len(sections))
	var cur strings.Builder
	stop := false

	flush := func() bool {
		if cur.Len() == 0 {
			return true
		}
		if len(packs) >= maxPacks {
			truncated = true
			stop = true
			return false
		}
		packs = append(packs, cur.String())
		cur.Reset()
		return true
	}
	write := func(s string) bool {
		if stop {
			return false
		}
		if cur.Len() > 0 && cur.Len()+len(s) > maxBytes {
			if !flush() {
				return false
			}
		}
		// Hard-split pieces that are larger than a whole pack.
		for len(s) > maxBytes {
			space := maxBytes - cur.Len()
			if space <= 0 {
				if !flush() {
					return false
				}
				space = maxBytes
			}
			cur.WriteString(s[:space])
			s = s[space:]
			if len(s) > 0 && !flush() {
				return false
			}
		}
		cur.WriteString(s)
		return true
	}

	for i, sec := range sections {
		if stop {
			break
		}
		header := "\n\n<!-- ===== " + sec.Name + " ===== -->\n"
		if !write(header) {
			break
		}
		text := sec.Text
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		ok := true
		for len(text) > 0 {
			idx := strings.IndexByte(text, '\n')
			var line string
			if idx < 0 {
				line = text
				text = ""
			} else {
				line = text[:idx+1]
				text = text[idx+1:]
			}
			if !write(line) {
				ok = false
				break
			}
		}
		if ok {
			fully[i] = true
		}
	}
	if !stop && cur.Len() > 0 {
		if len(packs) >= maxPacks {
			truncated = true
		} else {
			packs = append(packs, cur.String())
		}
	}
	return packs, fully, truncated
}
