//go:build windows

// Package eventlog reads Windows Event Log channels (live or from .evtx
// files) through the native Windows Event Log API and normalizes them.
package eventlog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"logprep/internal/model"
)

// ClassicChannels are the five classic Windows Event Log channels.
var ClassicChannels = []string{"System", "Application", "Security", "Setup", "ForwardedEvents"}

// ChannelStatus records what happened while querying one channel (or file).
type ChannelStatus struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`   // "live" or "file"
	Status    string `json:"status"` // "ok", "empty", "skipped", "error"
	Events    int    `json:"events"`
	Truncated bool   `json:"truncated"`
	Note      string `json:"note,omitempty"`
}

// Result is the outcome of an Event Log collection run.
type Result struct {
	Events   []model.Event
	Channels []ChannelStatus
	Notes    []string
}

// Options controls event collection.
type Options struct {
	Since, Until  time.Time
	Channels      []string // explicit channel names; empty = auto-select
	Exclude       []string // case-insensitive substrings to exclude
	Levels        []int    // event levels to include; empty = all
	MaxPerChannel int      // 0 = unlimited
	EvtxFiles     []string // offline .evtx files to include
	NoLive        bool
	Workers       int
	Redact        func(string) string
	Progress      func(done, total int)
}

type target struct {
	name    string
	kind    string // "live" or "file"
	path    string // channel name (live) or file path (file)
	logFile string // "" for live; .evtx path for EvtOpenPublisherMetadata
	flags   uint32
}

// SelectChannels returns the classic channels plus every enabled
// Administrative/Operational channel.
func SelectChannels() ([]string, error) {
	all, err := enumerateChannels()
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool, len(all))
	for _, n := range all {
		present[n] = true
	}
	seen := make(map[string]bool, len(all))
	var out []string
	for _, c := range ClassicChannels {
		if present[c] && !seen[c] {
			out = append(out, c)
			seen[c] = true
		}
	}
	for _, n := range all {
		if seen[n] {
			continue
		}
		lower := strings.ToLower(n)
		if strings.HasSuffix(lower, "/analytic") || strings.HasSuffix(lower, "/debug") {
			continue
		}
		if !channelEnabled(n) {
			continue
		}
		typ, err := channelType(n)
		if err != nil {
			continue
		}
		if typ != channelTypeAdmin && typ != channelTypeOperational {
			continue
		}
		out = append(out, n)
		seen[n] = true
	}
	return out, nil
}

// ExpandEvtxInputs turns a list of files/directories into a list of .evtx files.
func ExpandEvtxInputs(inputs []string) ([]string, []string) {
	var files, notes []string
	seen := map[string]bool{}
	add := func(p string) {
		key := strings.ToLower(filepath.Clean(p))
		if !seen[key] {
			seen[key] = true
			files = append(files, p)
		}
	}
	for _, in := range inputs {
		in = strings.TrimSpace(in)
		if in == "" {
			continue
		}
		info, err := os.Stat(in)
		if err != nil {
			notes = append(notes, fmt.Sprintf("evtx input %q: %v", in, err))
			continue
		}
		if info.IsDir() {
			entries, err := os.ReadDir(in)
			if err != nil {
				notes = append(notes, fmt.Sprintf("evtx directory %q: %v", in, err))
				continue
			}
			for _, e := range entries {
				if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".evtx") {
					abs, err := filepath.Abs(filepath.Join(in, e.Name()))
					if err == nil {
						add(abs)
					}
				}
			}
			continue
		}
		abs, err := filepath.Abs(in)
		if err != nil {
			abs = in
		}
		add(abs)
	}
	return files, notes
}

// BuildQuery builds the Event Log XPath for the time window and levels.
func BuildQuery(since, until time.Time, levels []int) string {
	var parts []string
	if len(levels) > 0 {
		ls := make([]string, 0, len(levels))
		for _, l := range levels {
			ls = append(ls, fmt.Sprintf("Level=%d", l))
		}
		parts = append(parts, "("+strings.Join(ls, " or ")+")")
	}
	// Event log timestamps have sub-millisecond precision; floor the lower
	// bound and ceil the upper bound, then post-filter on the exact time.
	sinceMS := since.UTC().Truncate(time.Millisecond)
	untilMS := until.UTC().Truncate(time.Millisecond)
	if untilMS.Before(until.UTC()) {
		untilMS = untilMS.Add(time.Millisecond)
	}
	parts = append(parts, fmt.Sprintf("TimeCreated[@SystemTime>='%s']", sinceMS.Format("2006-01-02T15:04:05.000Z")))
	parts = append(parts, fmt.Sprintf("TimeCreated[@SystemTime<='%s']", untilMS.Format("2006-01-02T15:04:05.000Z")))
	return "*[System[" + strings.Join(parts, " and ") + "]]"
}

// Collect runs the Event Log collection.
func Collect(opts Options) Result {
	var res Result
	var targets []target
	excluded := func(name string) bool {
		l := strings.ToLower(name)
		for _, ex := range opts.Exclude {
			ex = strings.ToLower(strings.TrimSpace(ex))
			if ex != "" && strings.Contains(l, ex) {
				return true
			}
		}
		return false
	}

	if !opts.NoLive {
		names := opts.Channels
		if len(names) == 0 {
			auto, err := SelectChannels()
			if err != nil {
				res.Notes = append(res.Notes, "channel auto-discovery failed ("+err.Error()+"); falling back to classic channels only")
				names = ClassicChannels
			} else {
				names = auto
			}
		}
		for _, n := range names {
			n = strings.TrimSpace(n)
			if n == "" || excluded(n) {
				continue
			}
			targets = append(targets, target{
				name:  n,
				kind:  "live",
				path:  n,
				flags: evtQueryChannelPath | evtQueryReverseDirection,
			})
		}
	}

	evtxNotes := []string{}
	if len(opts.EvtxFiles) > 0 {
		files, notes := ExpandEvtxInputs(opts.EvtxFiles)
		evtxNotes = append(evtxNotes, notes...)
		for _, f := range files {
			targets = append(targets, target{
				name:    "file:" + filepath.Base(f),
				kind:    "file",
				path:    f,
				logFile: f,
				flags:   evtQueryFilePath | evtQueryReverseDirection,
			})
		}
	}
	res.Notes = append(res.Notes, evtxNotes...)

	if len(targets) == 0 {
		return res
	}

	query := BuildQuery(opts.Since, opts.Until, opts.Levels)
	levelSet := map[int]bool{}
	for _, l := range opts.Levels {
		levelSet[l] = true
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
		if workers < 1 {
			workers = 1
		}
	}
	if workers > len(targets) {
		workers = len(targets)
	}

	pubs := newPublisherCache()
	statuses := make([]ChannelStatus, len(targets))
	events := make([][]model.Event, len(targets))
	redact := opts.Redact

	jobs := make(chan int)
	var wg sync.WaitGroup
	var doneCount int
	var mu sync.Mutex

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t := targets[i]
				statuses[i], events[i] = collectOne(t, query, opts, levelSet, pubs, redact)
				if opts.Progress != nil {
					mu.Lock()
					doneCount++
					d := doneCount
					mu.Unlock()
					opts.Progress(d, len(targets))
				}
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	for i, st := range statuses {
		res.Channels = append(res.Channels, st)
		res.Events = append(res.Events, events[i]...)
	}
	sort.SliceStable(res.Events, func(a, b int) bool {
		ea, eb := res.Events[a], res.Events[b]
		if !ea.When.Equal(eb.When) {
			return ea.When.Before(eb.When)
		}
		if ea.Channel != eb.Channel {
			return ea.Channel < eb.Channel
		}
		return ea.RecordID < eb.RecordID
	})
	return res
}

func collectOne(t target, query string, opts Options, levelSet map[int]bool, pubs *publisherCache, redact func(string) string) (ChannelStatus, []model.Event) {
	st := ChannelStatus{Name: t.name, Kind: t.kind}
	handle, err := evtQuery(t.path, query, t.flags)
	if err != nil {
		st.Status, st.Note = classifyErr(err)
		return st, nil
	}
	defer procEvtClose.Call(handle)

	var events []model.Event
	var handles [64]uintptr
	limit := opts.MaxPerChannel
	var renderErrs int
	limitHit := false

	for !limitHit {
		var returned uint32
		r1, _, e1 := procEvtNext.Call(handle, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&returned)))
		runtime.KeepAlive(&handles)
		if r1 == 0 {
			if errors.Is(e1, errNoMoreItems) {
				break
			}
			if returned == 0 {
				st.Status = "error"
				st.Note = "EvtNext: " + errnoOr(e1, "failed").Error()
				break
			}
		}
		if returned == 0 {
			break
		}
		for i := 0; i < int(returned); i++ {
			h := handles[i]
			if limit > 0 && len(events) >= limit {
				st.Truncated = true
				limitHit = true
				for j := i; j < int(returned); j++ {
					procEvtClose.Call(handles[j])
				}
				break
			}
			xmlText, rerr := evtRenderXML(h)
			if rerr != nil {
				renderErrs++
				procEvtClose.Call(h)
				continue
			}
			pe, ok := parseEventXML(xmlText)
			if !ok {
				renderErrs++
				procEvtClose.Call(h)
				continue
			}
			// Exact window filter (the XPath bound is rounded to milliseconds).
			if pe.When.Before(opts.Since) || pe.When.After(opts.Until) {
				procEvtClose.Call(h)
				continue
			}
			if len(levelSet) > 0 && !levelSet[pe.Level] {
				procEvtClose.Call(h)
				continue
			}
			msg := ""
			if pub := pubs.get(pe.Provider, t.logFile); pub != 0 {
				if m, ferr := evtFormatMessage(pub, h); ferr == nil {
					msg = m
				}
			}
			procEvtClose.Call(h)
			msg = normalizeMessage(msg)
			if msg == "" {
				msg = normalizeMessage(pe.Fallback)
			}
			if msg == "" {
				msg = "(no message text available)"
			}
			ev := model.Event{
				When:       pe.When,
				TimeUTC:    pe.When.UTC().Format("2006-01-02T15:04:05.000Z"),
				TimeLocal:  pe.When.Local().Format("2006-01-02T15:04:05.000-07:00"),
				Channel:    pe.Channel,
				Level:      model.LevelName(pe.Level),
				LevelValue: pe.Level,
				Provider:   pe.Provider,
				EventID:    pe.EventID,
				RecordID:   pe.RecordID,
				Computer:   pe.Computer,
				User:       pe.User,
				Message:    msg,
				Data:       pe.Data,
			}
			if ev.Channel == "" {
				ev.Channel = strings.TrimPrefix(t.name, "file:")
			}
			if redact != nil {
				ev.Message = redact(ev.Message)
				for k := range ev.Data {
					ev.Data[k].Value = redact(ev.Data[k].Value)
				}
			}
			events = append(events, ev)
		}
	}

	st.Events = len(events)
	if st.Status == "" {
		if st.Events > 0 {
			st.Status = "ok"
		} else {
			st.Status = "empty"
		}
	}
	var notes []string
	if st.Truncated {
		notes = append(notes, fmt.Sprintf("capped at %d most recent matching events", limit))
	}
	if renderErrs > 0 {
		notes = append(notes, fmt.Sprintf("%d event(s) could not be parsed/rendered", renderErrs))
	}
	if len(notes) > 0 {
		if st.Note != "" {
			st.Note += "; "
		}
		st.Note += strings.Join(notes, "; ")
	}
	return st, events
}

func classifyErr(err error) (string, string) {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errAccessDenied:
			return "skipped", "access denied — needs administrator"
		case errEvtChannelNotFound:
			return "skipped", "channel not found or disabled"
		case syscall.Errno(15005): // ERROR_EVT_CHANNEL_CANNOT_ACTIVATE / disabled
			return "skipped", "channel is disabled"
		}
	}
	return "error", err.Error()
}

// FormatLevels renders a level list like "critical,error,warning".
func FormatLevels(levels []int) string {
	names := make([]string, 0, len(levels))
	for _, l := range levels {
		names = append(names, model.LevelName(l))
	}
	return strings.Join(names, ",")
}
