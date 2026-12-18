//go:build windows

// Package gui serves a small local web UI for logprep and opens it in the
// default browser. No external network access or third-party dependencies.
package gui

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"logprep/internal/bundle"
	"logprep/internal/collector"
	"logprep/internal/logfiles"
	"logprep/internal/sysinfo"
)

//go:embed web/index.html
var webFS embed.FS

// Options configures the GUI server.
type Options struct {
	Addr   string
	NoOpen bool
}

type server struct {
	info             sysinfo.Info
	outParentDefault string

	mu  sync.Mutex
	job *job
}

type resultView struct {
	Dir                string         `json:"dir"`
	Zip                string         `json:"zip,omitempty"`
	ZipName            string         `json:"zip_name,omitempty"`
	Events             int            `json:"events"`
	Levels             map[string]int `json:"levels"`
	ChannelsCollected  int            `json:"channels_with_events"`
	ChannelsQueried    int            `json:"channels_queried"`
	TextArtifacts      int            `json:"text_artifacts"`
	PresenceArtifacts  int            `json:"presence_artifacts"`
	TruncatedArtifacts int            `json:"truncated_artifacts"`
	PastePacks         int            `json:"paste_packs"`
	PasteTruncated     bool           `json:"paste_truncated"`
	DurationSeconds    float64        `json:"duration_seconds"`
	PromptIncluded     bool           `json:"prompt_included"`
	Notes              []string       `json:"notes,omitempty"`
}

type job struct {
	mu       sync.Mutex
	ID       string
	state    string // running | done | error
	stage    string
	log      []string
	started  time.Time
	finished time.Time
	result   *resultView
	errMsg   string
}

type jobView struct {
	ID       string      `json:"id,omitempty"`
	State    string      `json:"state"`
	Stage    string      `json:"stage,omitempty"`
	Log      []string    `json:"log"`
	Started  *time.Time  `json:"started,omitempty"`
	Finished *time.Time  `json:"finished,omitempty"`
	Result   *resultView `json:"result,omitempty"`
	Error    string      `json:"error,omitempty"`
}

func (j *job) addLog(stage, msg string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.stage = stage
	j.log = append(j.log, time.Now().Format("15:04:05")+"  "+msg)
	if len(j.log) > 400 {
		j.log = j.log[len(j.log)-400:]
	}
}

func (j *job) finish(res *collector.Result, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.finished = time.Now()
	if err != nil {
		j.state = "error"
		j.errMsg = err.Error()
		return
	}
	m := res.Manifest
	j.state = "done"
	rv := &resultView{
		Dir:                res.Dir,
		Zip:                res.ZipPath,
		Events:             m.EventLog.Total,
		Levels:             m.EventLog.Levels,
		ChannelsCollected:  m.EventLog.ChannelsCollected,
		ChannelsQueried:    m.EventLog.ChannelsQueried,
		TextArtifacts:      m.Totals.TextArtifacts,
		PresenceArtifacts:  m.Totals.PresenceArtifacts,
		TruncatedArtifacts: m.Totals.TruncatedArtifacts,
		PastePacks:         m.Totals.PastePacks,
		PasteTruncated:     m.Totals.PasteTruncated,
		DurationSeconds:    res.Duration.Seconds(),
		PromptIncluded:     m.Prompt.ProblemIncluded || m.Prompt.ContextIncluded || m.Prompt.InstructionsIncluded,
		Notes:              res.Notes,
	}
	if res.ZipPath != "" {
		rv.ZipName = filepath.Base(res.ZipPath)
	}
	j.result = rv
}

func (j *job) view() jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	logs := make([]string, len(j.log))
	copy(logs, j.log)
	v := jobView{ID: j.ID, State: j.state, Stage: j.stage, Log: logs, Result: j.result, Error: j.errMsg}
	if !j.started.IsZero() {
		t := j.started
		v.Started = &t
	}
	if !j.finished.IsZero() {
		t := j.finished
		v.Finished = &t
	}
	return v
}

func (j *job) dirAndZip() (string, string, *resultView) {
	j.mu.Lock()
	defer j.mu.Unlock()
	r := j.result
	dir := ""
	if r != nil {
		dir = r.Dir
	}
	zip := ""
	if r != nil {
		zip = r.Zip
	}
	return dir, zip, r
}

type defaultsResponse struct {
	Host         string `json:"host"`
	User         string `json:"user"`
	Elevated     bool   `json:"elevated"`
	OS           string `json:"os"`
	Timezone     string `json:"timezone"`
	DefaultDays  int    `json:"defaultDays"`
	OutParent    string `json:"outParent"`
	Version      string `json:"version"`
	CatalogCount int    `json:"catalogCount"`
}

type collectRequest struct {
	Days                int      `json:"days"`
	Since               string   `json:"since"`
	Until               string   `json:"until"`
	OutParent           string   `json:"outParent"`
	Zip                 bool     `json:"zip"`
	IncludeEvents       bool     `json:"includeEvents"`
	IncludeFiles        bool     `json:"includeFiles"`
	Discover            bool     `json:"discover"`
	Levels              []string `json:"levels"`
	ScanRoots           string   `json:"scanRoots"`
	ExcludeChannels     string   `json:"excludeChannels"`
	RedactSecrets       bool     `json:"redactSecrets"`
	RedactPII           bool     `json:"redactPII"`
	MaxFileMB           float64  `json:"maxFileMB"`
	MaxTotalMB          float64  `json:"maxTotalMB"`
	MaxEventsPerChannel int      `json:"maxEventsPerChannel"`
	MaxClusters         int      `json:"maxClusters"`
	Problem             string   `json:"problem"`
	Context             string   `json:"context"`
	Instructions        string   `json:"instructions"`
}

// Run starts the local GUI server and opens the default browser.
func Run(opts Options) error {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:0"
	}
	info := sysinfo.Collect()
	home, _ := os.UserHomeDir()
	outParent := filepath.Join(home, "Documents", "logprep")
	if home == "" {
		outParent = "logprep-bundles"
	}
	s := &server{info: info, outParentDefault: outParent}

	indexHTML, err := webFS.ReadFile("web/index.html")
	if err != nil {
		return fmt.Errorf("embedded UI missing: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/api/defaults", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, defaultsResponse{
			Host:         info.Hostname,
			User:         info.User,
			Elevated:     info.Elevated,
			OS:           info.OS.Description(),
			Timezone:     info.Timezone,
			DefaultDays:  3,
			OutParent:    outParent,
			Version:      bundle.ToolVersion,
			CatalogCount: len(logfiles.BuiltinCatalog),
		})
	})
	mux.HandleFunc("/api/collect", s.handleCollect)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/preview", s.handlePreview)
	mux.HandleFunc("/api/open", s.handleOpen)
	mux.HandleFunc("/api/download", s.handleDownload)

	ln, err := net.Listen("tcp", opts.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", opts.Addr, err)
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	urlHost := host
	if urlHost == "" || urlHost == "0.0.0.0" || urlHost == "::" || urlHost == "[::]" {
		urlHost = "127.0.0.1"
	}
	url := fmt.Sprintf("http://%s/", net.JoinHostPort(urlHost, port))
	fmt.Printf("logprep GUI %s\n", bundle.ToolVersion)
	fmt.Printf("Open: %s\n", url)
	fmt.Printf("Host: %s (%s) — %s\n", info.Hostname, info.OS.Description(), map[bool]string{true: "elevated (administrator)", false: "standard user — run as administrator for the Security log and protected files"}[info.Elevated])
	fmt.Println("Keep this window open while using the GUI. Press Ctrl+C to stop.")
	if !opts.NoOpen {
		if err := openBrowser(url); err != nil {
			fmt.Printf("Could not open the browser automatically (%v); open the URL above manually.\n", err)
		}
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func openBrowser(url string) error {
	// rundll32's FileProtocolHandler opens the URL with the default browser.
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	return cmd.Start()
}

func (s *server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	j := s.job
	s.mu.Unlock()
	if j == nil {
		writeJSON(w, http.StatusOK, jobView{State: "idle", Log: []string{}})
		return
	}
	writeJSON(w, http.StatusOK, j.view())
}

func (s *server) handleCollect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type application/json required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req collectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	opts, err := s.buildOptions(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	if s.job != nil && s.job.view().State == "running" {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "a collection is already running")
		return
	}
	j := &job{ID: time.Now().Format("20060102-150405"), state: "running", stage: "starting", started: time.Now()}
	j.log = append(j.log, time.Now().Format("15:04:05")+"  Collection requested")
	s.job = j
	s.mu.Unlock()

	go func() {
		res, runErr := collector.Run(opts, func(stage, msg string) { j.addLog(stage, msg) })
		j.finish(res, runErr)
	}()
	writeJSON(w, http.StatusOK, j.view())
}

func (s *server) buildOptions(req collectRequest) (collector.Options, error) {
	var opts collector.Options
	if !req.IncludeEvents && !req.IncludeFiles {
		return opts, errors.New("choose at least one source: Windows Event Log or log files")
	}
	limitMB := 10240
	if req.MaxTotalMB > float64(limitMB) {
		return opts, fmt.Errorf("max total size must be %d MB or less", limitMB)
	}

	// Time window.
	since, _, err := collector.ParseTimeArg(req.Since)
	if err != nil {
		return opts, fmt.Errorf("since: %w", err)
	}
	until, untilDateOnly, err := collector.ParseTimeArg(req.Until)
	if err != nil {
		return opts, fmt.Errorf("until: %w", err)
	}
	if untilDateOnly {
		until = until.Add(24*time.Hour - time.Millisecond)
	}
	days := req.Days
	if since.IsZero() {
		if days == 0 {
			days = 3
		}
		if days < 1 || days > 3660 {
			return opts, errors.New("look-back days must be between 1 and 3660")
		}
	}
	if !since.IsZero() && !until.IsZero() && !since.Before(until) {
		return opts, errors.New("the 'since' time must be before the 'until' time")
	}
	if !since.IsZero() && until.IsZero() && !since.Before(time.Now()) {
		return opts, errors.New("the 'since' time is in the future")
	}

	// Levels.
	if req.IncludeEvents && len(req.Levels) == 0 {
		return opts, errors.New("select at least one event level")
	}
	levels, err := collector.ParseLevelsList(req.Levels)
	if err != nil {
		return opts, err
	}

	// Output folder.
	parent := strings.TrimSpace(req.OutParent)
	if parent == "" {
		parent = s.outParentDefault
	}
	if strings.HasPrefix(parent, "~") {
		if home, herr := os.UserHomeDir(); herr == nil {
			parent = filepath.Join(home, parent[1:])
		}
	}
	parent = os.ExpandEnv(parent)
	parentAbs, err := filepath.Abs(parent)
	if err != nil {
		return opts, fmt.Errorf("output folder: %w", err)
	}
	if fi, serr := os.Stat(parentAbs); serr == nil && !fi.IsDir() {
		return opts, errors.New("output location is a file, not a folder")
	}
	if err := os.MkdirAll(parentAbs, 0o755); err != nil {
		return opts, fmt.Errorf("cannot create output folder %q: %w", parentAbs, err)
	}
	outDir := filepath.Join(parentAbs, collector.DefaultBundleName(s.info.Hostname, time.Now()))

	maxFileMB := req.MaxFileMB
	if maxFileMB <= 0 {
		maxFileMB = 4
	}
	if maxFileMB > 1024 {
		maxFileMB = 1024
	}
	maxTotalMB := req.MaxTotalMB
	if maxTotalMB <= 0 {
		maxTotalMB = 200
	}
	maxPerCh := req.MaxEventsPerChannel
	if maxPerCh <= 0 {
		maxPerCh = 5000
	}
	maxClusters := req.MaxClusters
	if maxClusters <= 0 {
		maxClusters = 60
	}
	if maxClusters > 500 {
		maxClusters = 500
	}

	opts = collector.Options{
		Days:                days,
		Since:               since,
		Until:               until,
		OutDir:              outDir,
		Zip:                 req.Zip,
		IncludeEvents:       req.IncludeEvents,
		IncludeFiles:        req.IncludeFiles,
		Discover:            req.Discover,
		ChannelsLabel:       "auto",
		ExcludeChannels:     collector.SplitList(req.ExcludeChannels, ",;"),
		Levels:              levels,
		ScanRoots:           collector.SplitList(req.ScanRoots, "\r\n,;"),
		RedactSecrets:       req.RedactSecrets,
		RedactPII:           req.RedactPII,
		MaxEventsPerChannel: maxPerCh,
		MaxEvents:           100000,
		MaxFileBytes:        int64(maxFileMB * 1024 * 1024),
		MaxTotalBytes:       int64(maxTotalMB * 1024 * 1024),
		MaxClusters:         maxClusters,
		MaxPasteBytes:       100000,
		MaxPastePacks:       20,
		Problem:             strings.TrimSpace(req.Problem),
		Context:             strings.TrimSpace(req.Context),
		Instructions:        strings.TrimSpace(req.Instructions),
	}
	return opts, nil
}

var previewNames = map[string]bool{
	"START_HERE.md": true,
	"digest.md":     true,
	"prompt.md":     true,
	"manifest.json": true,
	"timeline.md":   true,
}

func (s *server) handlePreview(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !previewNames[name] {
		writeError(w, http.StatusBadRequest, "unknown preview file")
		return
	}
	dir, _, _ := s.currentResult()
	if dir == "" {
		writeError(w, http.StatusNotFound, "no completed bundle yet")
		return
	}
	full := filepath.Join(dir, name)
	f, err := os.Open(full)
	if err != nil {
		writeError(w, http.StatusNotFound, "file not found in bundle")
		return
	}
	defer f.Close()
	limit := int64(300000)
	if name == "manifest.json" {
		limit = 1500000
	}
	data, rerr := io.ReadAll(io.LimitReader(f, limit+1))
	if rerr != nil {
		writeError(w, http.StatusInternalServerError, rerr.Error())
		return
	}
	truncated := int64(len(data)) > limit
	if truncated {
		data = data[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "text": string(data), "truncated": truncated})
}

func (s *server) currentResult() (string, string, *resultView) {
	s.mu.Lock()
	j := s.job
	s.mu.Unlock()
	if j == nil {
		return "", "", nil
	}
	return j.dirAndZip()
}

func (s *server) handleOpen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	dir, _, _ := s.currentResult()
	if dir == "" {
		writeError(w, http.StatusNotFound, "no completed bundle yet")
		return
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		writeError(w, http.StatusNotFound, "bundle folder no longer exists")
		return
	}
	// explorer.exe returns exit code 1 even on success; ignore the exit status.
	_ = exec.Command("explorer.exe", dir).Start()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	_, zipPath, rv := s.currentResult()
	if zipPath == "" || rv == nil {
		writeError(w, http.StatusNotFound, "no ZIP archive available (the ZIP option may have been off)")
		return
	}
	if fi, err := os.Stat(zipPath); err != nil || fi.IsDir() {
		writeError(w, http.StatusNotFound, "ZIP archive no longer exists")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, rv.ZipName))
	http.ServeFile(w, r, zipPath)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
