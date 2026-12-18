//go:build windows

package logfiles

import "time"

// Artifact is a discovered log file as recorded in the bundle manifest.
// Content and Hits are runtime-only and not serialized into manifest.json.
type Artifact struct {
	ID            string    `json:"id"` // bundle-relative path, e.g. logs/cbs/CBS.log
	Source        string    `json:"source"`
	Title         string    `json:"title"`
	Category      string    `json:"category"`
	OriginalPath  string    `json:"original_path"`
	ModTime       time.Time `json:"modified"`
	OriginalSize  int64     `json:"original_size"`
	IncludedBytes int       `json:"included_bytes"`
	Truncated     bool      `json:"truncated"`
	Encoding      string    `json:"encoding,omitempty"`
	Kind          string    `json:"kind"`   // text | presence
	Status        string    `json:"status"` // included | empty | presence | error | skipped
	Note          string    `json:"note,omitempty"`
	Error         string    `json:"error,omitempty"`
	SHA256        string    `json:"sha256,omitempty"`
	Lines         int       `json:"lines,omitempty"`
	ErrorLines    int       `json:"error_like_lines,omitempty"`
	Priority      int       `json:"-"`

	Content string   `json:"-"`
	Hits    []string `json:"-"`
}
