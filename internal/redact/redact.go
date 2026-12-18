// Package redact scrubs secrets (and optionally PII) from log text before it
// is written into a bundle that will be shared with an AI service.
package redact

import (
	"regexp"
	"sync/atomic"
)

type rule struct {
	name string
	re   *regexp.Regexp
	repl string
}

var secretRules = []rule{
	{"private_key_block", regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[REDACTED_PRIVATE_KEY]"},
	{"url_userinfo", regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@`), "${1}[REDACTED]@"},
	{"auth_scheme", regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}`), "$1 [REDACTED]"},
	{"key_value_secret", regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|secret|client[_\- ]?secret|api[_\- ]?key|apikey|access[_\- ]?key|auth[_\- ]?token|access[_\- ]?token|refresh[_\- ]?token|token|private[_\- ]?key)\b(\s*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`), "$1$2[REDACTED]"},
	{"aws_access_key", regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "[REDACTED_AWS_KEY]"},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`), "[REDACTED_JWT]"},
	{"github_token", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`), "[REDACTED_TOKEN]"},
	{"openai_key", regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}\b`), "[REDACTED_TOKEN]"},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{30,}\b`), "[REDACTED_TOKEN]"},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`), "[REDACTED_TOKEN]"},
}

var piiRules = []rule{
	{"email", regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), "[EMAIL]"},
	{"mac", regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`), "[MAC]"},
	{"ipv4", regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "[IP]"},
}

// Redactor optionally scrubs secrets and PII. It is safe for concurrent use.
type Redactor struct {
	secrets bool
	pii     bool
	counts  []atomic.Int64
}

const numRules = 64

// New creates a Redactor. A nil *Redactor is valid and passes text through.
func New(secrets, pii bool) *Redactor {
	return &Redactor{secrets: secrets, pii: pii, counts: make([]atomic.Int64, numRules)}
}

// Enabled reports whether any redaction is active.
func (r *Redactor) Enabled() bool {
	return r != nil && (r.secrets || r.pii)
}

// Text returns s with configured replacements applied.
func (r *Redactor) Text(s string) string {
	if r == nil || (!r.secrets && !r.pii) || s == "" {
		return s
	}
	idx := 0
	if r.secrets {
		for _, rl := range secretRules {
			out, n := replaceCount(rl.re, s, rl.repl)
			if n > 0 {
				s = out
				r.counts[idx].Add(int64(n))
			}
			idx++
		}
	}
	if r.pii {
		for _, rl := range piiRules {
			out, n := replaceCount(rl.re, s, rl.repl)
			if n > 0 {
				s = out
				r.counts[idx].Add(int64(n))
			}
			idx++
		}
	}
	return s
}

func replaceCount(re *regexp.Regexp, s, repl string) (string, int) {
	n := 0
	out := re.ReplaceAllStringFunc(s, func(m string) string {
		n++
		return re.ReplaceAllString(m, repl)
	})
	return out, n
}

// Counts returns the number of replacements per rule name (only non-zero).
func (r *Redactor) Counts() map[string]int64 {
	out := map[string]int64{}
	if r == nil {
		return out
	}
	idx := 0
	if r.secrets {
		for _, rl := range secretRules {
			if n := r.counts[idx].Load(); n > 0 {
				out[rl.name] += n
			}
			idx++
		}
	}
	if r.pii {
		for _, rl := range piiRules {
			if n := r.counts[idx].Load(); n > 0 {
				out[rl.name] += n
			}
			idx++
		}
	}
	return out
}

// Total returns the total number of replacements made.
func (r *Redactor) Total() int64 {
	var t int64
	for _, c := range r.Counts() {
		t += c
	}
	return t
}
