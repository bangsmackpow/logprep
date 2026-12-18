// Package model holds the normalized data types shared across logprep.
package model

import (
	"strings"
	"time"
)

// Field is a single named EventData value from a Windows event.
type Field struct {
	Name  string `json:"name,omitempty"`
	Value string `json:"value"`
}

// Event is a normalized Windows Event Log record.
type Event struct {
	When       time.Time `json:"-"`
	TimeUTC    string    `json:"time"`
	TimeLocal  string    `json:"time_local"`
	Channel    string    `json:"channel"`
	Level      string    `json:"level"`
	LevelValue int       `json:"level_value"`
	Provider   string    `json:"provider"`
	EventID    int       `json:"event_id"`
	RecordID   int64     `json:"record_id"`
	Computer   string    `json:"computer,omitempty"`
	User       string    `json:"user,omitempty"`
	Message    string    `json:"message"`
	Data       []Field   `json:"data,omitempty"`
}

// LocalTimeLayout is the timestamp layout used in timeline.txt / digest.md.
const LocalTimeLayout = "2006-01-02 15:04:05"

// LevelName maps a Windows event level value to a lowercase name.
func LevelName(v int) string {
	switch v {
	case 1:
		return "critical"
	case 2:
		return "error"
	case 3:
		return "warning"
	case 4:
		return "info"
	case 5:
		return "verbose"
	default:
		return "info"
	}
}

// LevelRank orders levels by severity (lower = more severe).
func LevelRank(name string) int {
	switch name {
	case "critical":
		return 0
	case "error":
		return 1
	case "warning":
		return 2
	case "info":
		return 3
	case "verbose":
		return 4
	default:
		return 5
	}
}

// OneLine collapses all whitespace in s into single spaces and truncates to
// maxRunes runes (0 = no limit).
func OneLine(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if maxRunes > 0 {
		rs := []rune(out)
		if len(rs) > maxRunes {
			return string(rs[:maxRunes]) + "…"
		}
	}
	return out
}

// TimelineLine renders an event as a single pipe-separated line for agents.
func (e Event) TimelineLine() string {
	ts := e.When.Local().Format("2006-01-02T15:04:05.000-07:00")
	msg := OneLine(e.Message, 1200)
	if msg == "" {
		msg = "(no message text)"
	}
	return ts + " | " + strings.ToUpper(e.Level) + " | " + e.Channel + " | " + e.Provider + " (" + itoa(e.EventID) + ") | " + msg
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
