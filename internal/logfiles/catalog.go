//go:build windows

// Package logfiles discovers and reads Windows log files (catalog of known
// locations, loose auto-discovery, folder scans, and offline text extraction).
package logfiles

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// CatalogEntry describes one log source pattern.
type CatalogEntry struct {
	Name     string `json:"name"`               // slug, e.g. "cbs"
	Code     string `json:"code,omitempty"`     // short folder name under logs/ (default: first 8 chars of Name)
	Title    string `json:"title"`              // human readable description
	Category string `json:"category"`           // windows, setup, crash, wer, security, app, dev, iis, sql, scan, custom
	Pattern  string `json:"pattern"`            // env-expanded glob, supports ** and * (case-insensitive)
	Kind     string `json:"kind,omitempty"`     // "text" (default) or "presence"
	Note     string `json:"note,omitempty"`     // hint shown in manifest/digest
	Priority int    `json:"priority,omitempty"` // lower = included/processed first
	Loose    bool   `json:"loose,omitempty"`    // broad auto-discovery entry
}

// BuiltinCatalog is the curated list of known Windows and application log
// locations. Lower priority values are processed (and budgeted) first.
// Code values are kept short because they become folder names under logs/ in
// the bundle (short paths matter for ZIP extraction on Windows).
var BuiltinCatalog = []CatalogEntry{
	// ---- Crash dumps (presence only: binary) ----
	{Name: "minidump", Code: "mini", Title: "Windows kernel crash dumps (Minidump)", Category: "crash", Pattern: `%SystemRoot%\Minidump\*.dmp`, Kind: "presence", Priority: 5, Note: "Kernel crash dump (binary — presence recorded only)"},
	{Name: "memory-dmp", Code: "memdmp", Title: "Windows memory dump (MEMORY.DMP)", Category: "crash", Pattern: `%SystemRoot%\MEMORY.DMP`, Kind: "presence", Priority: 5, Note: "Kernel crash dump (binary — presence recorded only)"},
	{Name: "livekernel", Code: "livekrn", Title: "LiveKernelReports dumps", Category: "crash", Pattern: `%SystemRoot%\LiveKernelReports\**\*.dmp`, Kind: "presence", Priority: 5, Note: "Live kernel dump (binary — presence recorded only)"},
	{Name: "crashdumps", Code: "crashd", Title: "Application crash dumps (CrashDumps)", Category: "crash", Pattern: `%LOCALAPPDATA%\CrashDumps\*.dmp`, Kind: "presence", Priority: 5, Note: "User-mode crash dump (binary — presence recorded only)"},

	// ---- Windows Error Reporting ----
	{Name: "wer-programdata", Code: "wer-pd", Title: "Windows Error Reporting archive (ProgramData)", Category: "wer", Pattern: `%ProgramData%\Microsoft\Windows\WER\ReportArchive\**\Report.wer`, Priority: 10, Note: "WER crash report (UTF-16 key/value text)"},
	{Name: "wer-queue", Code: "wer-q", Title: "Windows Error Reporting queue (ProgramData)", Category: "wer", Pattern: `%ProgramData%\Microsoft\Windows\WER\ReportQueue\**\Report.wer`, Priority: 10, Note: "WER queued report (UTF-16 key/value text)"},
	{Name: "wer-user-archive", Code: "wer-ua", Title: "Windows Error Reporting archive (user)", Category: "wer", Pattern: `%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive\**\Report.wer`, Priority: 10, Note: "WER crash report (UTF-16 key/value text)"},
	{Name: "wer-user-queue", Code: "wer-uq", Title: "Windows Error Reporting queue (user)", Category: "wer", Pattern: `%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue\**\Report.wer`, Priority: 10, Note: "WER queued report (UTF-16 key/value text)"},

	// ---- Setup / upgrade / drivers ----
	{Name: "panther", Code: "panther", Title: "Windows Setup / upgrade logs (Panther)", Category: "setup", Pattern: `%SystemRoot%\Panther\**\*.log`, Priority: 15, Note: "Setup, upgrade and feature-update logs: setupact.log, setuperr.log, unattendqc.log ..."},
	{Name: "sysprep", Code: "sysprep", Title: "Sysprep logs", Category: "setup", Pattern: `%SystemRoot%\System32\Sysprep\Panther\*.log`, Priority: 15},
	{Name: "setupapi", Code: "setupapi", Title: "Device and driver install logs (setupapi)", Category: "setup", Pattern: `%SystemRoot%\INF\setupapi*.log`, Priority: 20, Note: "Device/driver installation"},

	// ---- Servicing / Windows Update ----
	{Name: "cbs", Code: "cbs", Title: "Component-Based Servicing (CBS)", Category: "windows", Pattern: `%SystemRoot%\Logs\CBS\CBS.log`, Priority: 25, Note: "Windows Update / component store servicing"},
	{Name: "cbs-persist", Code: "cbs-p", Title: "Component-Based Servicing (CBS persist)", Category: "windows", Pattern: `%SystemRoot%\Logs\CBS\CbsPersist_*.log`, Priority: 25, Note: "Rotated CBS logs"},
	{Name: "dism", Code: "dism", Title: "Deployment Image Servicing (DISM)", Category: "windows", Pattern: `%SystemRoot%\Logs\DISM\dism.log`, Priority: 25},
	{Name: "windowsupdate", Code: "winupd", Title: "Windows Update logs", Category: "windows", Pattern: `%SystemRoot%\Logs\WindowsUpdate\*.log`, Priority: 30},
	{Name: "mosetup", Code: "mosetup", Title: "Modern Setup / upgrade logs", Category: "windows", Pattern: `%SystemRoot%\Logs\MoSetup\*.log`, Priority: 30},
	{Name: "netsetup", Code: "netsetup", Title: "Network setup logs", Category: "windows", Pattern: `%SystemRoot%\Logs\NetSetup\*.log`, Priority: 30},
	{Name: "sih", Code: "sih", Title: "Servicing Initiated Handler logs", Category: "windows", Pattern: `%SystemRoot%\Logs\SIH\*.log`, Priority: 30},
	{Name: "waasmedic", Code: "waas", Title: "WaaS Medic logs", Category: "windows", Pattern: `%SystemRoot%\Logs\waasmedic\*.log`, Priority: 30},
	{Name: "measuredboot", Code: "mboot", Title: "Measured Boot logs", Category: "windows", Pattern: `%SystemRoot%\Logs\MeasuredBoot\*.log`, Priority: 30},
	{Name: "reportingevents", Code: "repevt", Title: "Windows Update ReportingEvents", Category: "windows", Pattern: `%SystemRoot%\SoftwareDistribution\ReportingEvents.log`, Priority: 30},
	{Name: "windowsupdate-etl", Code: "wu-etl", Title: "Windows Update ETW traces", Category: "windows", Pattern: `%SystemRoot%\Logs\WindowsUpdate\*.etl`, Kind: "presence", Priority: 31, Note: "ETW trace (binary — presence recorded only)"},
	{Name: "deliveryoptimization", Code: "delopt", Title: "Delivery Optimization logs", Category: "windows", Pattern: `%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs\*.log`, Priority: 35},

	// ---- Security / management ----
	{Name: "defender", Code: "defend", Title: "Microsoft Defender support logs (MPLog)", Category: "security", Pattern: `%ProgramData%\Microsoft\Windows Defender\Support\*.log`, Priority: 40, Note: "Defender antimalware / scan / update logs"},
	{Name: "sccm", Code: "sccm", Title: "SCCM / Configuration Manager client logs", Category: "enterprise", Pattern: `%SystemRoot%\ccm\Logs\*.log`, Priority: 40},
	{Name: "debug-logs", Code: "windbg", Title: `Windows debug logs (Windows\debug)`, Category: "windows", Pattern: `%SystemRoot%\debug\*.log`, Priority: 42, Note: "NetSetup.LOG, wlsetup.log, MRT.log, spupdsvc.log and similar"},
	{Name: "security-logs", Code: "seclog", Title: "Local security policy logs", Category: "security", Pattern: `%SystemRoot%\security\logs\*.log`, Priority: 44},

	// ---- Database / web servers ----
	{Name: "sql-errorlog", Code: "sql", Title: "SQL Server ERRORLOG", Category: "sql", Pattern: `%ProgramFiles%\Microsoft SQL Server\*\MSSQL\Log\ERRORLOG*`, Priority: 50},
	{Name: "sql-agent", Code: "sqlagt", Title: "SQL Server Agent logs", Category: "sql", Pattern: `%ProgramFiles%\Microsoft SQL Server\*\MSSQL\Log\SQLAGENT*.OUT`, Priority: 50},
	{Name: "iis-inetpub", Code: "iis", Title: "IIS logs (inetpub)", Category: "iis", Pattern: `%SystemDrive%\inetpub\logs\LogFiles\**\*.log`, Priority: 55},
	{Name: "system32-logfiles", Code: "syslogs", Title: `Windows service logs (System32\LogFiles)`, Category: "windows", Pattern: `%SystemRoot%\System32\LogFiles\**\*.log`, Priority: 60, Note: "IIS (W3SVC), Windows Firewall, DHCP, Hyper-V and other service logs"},

	// ---- Installer / temp logs ----
	{Name: "temp-user", Code: "tmpu", Title: "User temp logs (installer / MSI logs)", Category: "app", Pattern: `%TEMP%\*.log`, Priority: 70},
	{Name: "temp-system", Code: "tmps", Title: "System temp logs", Category: "app", Pattern: `%SystemRoot%\Temp\*.log`, Priority: 71},

	// ---- Common applications ----
	{Name: "docker", Code: "docker", Title: "Docker Desktop logs", Category: "app", Pattern: `%LOCALAPPDATA%\Docker\log\**\*.log`, Priority: 90},
	{Name: "chrome-debug", Code: "chrome", Title: "Google Chrome debug log", Category: "app", Pattern: `%LOCALAPPDATA%\Google\Chrome\User Data\chrome_debug.log`, Priority: 90},
	{Name: "chrome-update", Code: "gupd", Title: "Google Update logs", Category: "app", Pattern: `%LOCALAPPDATA%\Google\Update\*.log`, Priority: 90},
	{Name: "edge-debug", Code: "edge", Title: "Microsoft Edge debug log", Category: "app", Pattern: `%LOCALAPPDATA%\Microsoft\Edge\User Data\edge_debug.log`, Priority: 90},
	{Name: "edge-update", Code: "eupd", Title: "Microsoft Edge Update logs", Category: "app", Pattern: `%LOCALAPPDATA%\Microsoft\EdgeUpdate\Log\*.log`, Priority: 90},
	{Name: "teams-classic", Code: "teams", Title: "Microsoft Teams (classic) logs", Category: "app", Pattern: `%APPDATA%\Microsoft\Teams\logs.txt`, Priority: 90},
	{Name: "teams-new", Code: "teamsn", Title: "Microsoft Teams (new) logs", Category: "app", Pattern: `%LOCALAPPDATA%\Packages\MSTeams_*\LocalCache\Local\Microsoft\MSTeams\Logs\*.log`, Priority: 90},
	{Name: "slack", Code: "slack", Title: "Slack logs", Category: "app", Pattern: `%APPDATA%\Slack\logs\**\*.log`, Priority: 92},
	{Name: "slack-txt", Code: "slackt", Title: "Slack logs", Category: "app", Pattern: `%APPDATA%\Slack\logs.txt`, Priority: 92},
	{Name: "vscode", Code: "vscode", Title: "Visual Studio Code logs", Category: "dev", Pattern: `%APPDATA%\Code\logs\**\*.log`, Priority: 100},
	{Name: "npm", Code: "npm", Title: "npm debug logs (LocalAppData)", Category: "dev", Pattern: `%LOCALAPPDATA%\npm-cache\_logs\*.log`, Priority: 110},
	{Name: "npm-roaming", Code: "npmr", Title: "npm debug logs (AppData)", Category: "dev", Pattern: `%APPDATA%\npm-cache\_logs\*.log`, Priority: 110},

	// ---- Broad discovery ----
	{Name: "windows-logs-other", Code: "wlogs", Title: `Other logs under Windows\Logs`, Category: "windows", Pattern: `%SystemRoot%\Logs\**\*.log`, Priority: 200},
	{Name: "windows-logs-txt", Code: "wlogs-t", Title: `Text logs under Windows\Logs`, Category: "windows", Pattern: `%SystemRoot%\Logs\**\*.txt`, Priority: 201},
	{Name: "appdata-discovery", Code: "appdata", Title: "Discovered logs in %APPDATA%", Category: "app", Pattern: `%APPDATA%\**\*.log`, Priority: 300, Loose: true},
	{Name: "localappdata-discovery", Code: "localapp", Title: "Discovered logs in %LOCALAPPDATA%", Category: "app", Pattern: `%LOCALAPPDATA%\**\*.log`, Priority: 301, Loose: true},
	{Name: "programdata-discovery", Code: "progdat", Title: "Discovered logs in %ProgramData%", Category: "app", Pattern: `%ProgramData%\**\*.log`, Priority: 302, Loose: true},
}

// DefaultScanExtensions are file extensions picked up in --scan folders.
var DefaultScanExtensions = []string{"log", "txt", "out", "wer", "jsonl", "ndjson", "gz", "zip"}

// LoadCatalogFile loads a JSON overlay catalog: either a top-level array of
// entries or an object {"entries": [...]}.
func LoadCatalogFile(path string) ([]CatalogEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	var entries []CatalogEntry
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, fmt.Errorf("parse catalog %s: %w", path, err)
		}
	} else {
		var wrapper struct {
			Entries []CatalogEntry `json:"entries"`
		}
		if err := json.Unmarshal(data, &wrapper); err != nil {
			return nil, fmt.Errorf("parse catalog %s: %w", path, err)
		}
		entries = wrapper.Entries
	}
	for i := range entries {
		e := &entries[i]
		e.Name = normalizeSlug(e.Name)
		if e.Name == "" || strings.TrimSpace(e.Pattern) == "" {
			return nil, fmt.Errorf("catalog %s: entry %d needs both \"name\" and \"pattern\"", path, i+1)
		}
		e.Code = normalizeSlug(e.Code)
		e.Kind = strings.ToLower(strings.TrimSpace(e.Kind))
		if e.Kind == "" {
			e.Kind = "text"
		}
		if e.Kind != "text" && e.Kind != "presence" {
			return nil, fmt.Errorf("catalog %s: entry %q has invalid kind %q (use text or presence)", path, e.Name, e.Kind)
		}
		if e.Category == "" {
			e.Category = "custom"
		}
		if e.Title == "" {
			e.Title = e.Name
		}
		if e.Priority == 0 {
			e.Priority = 150
		}
	}
	return entries, nil
}

// MergeCatalog merges an overlay into the builtin catalog (overlay entries
// with the same name replace builtin ones) and sorts by priority.
func MergeCatalog(builtin, overlay []CatalogEntry) []CatalogEntry {
	out := make([]CatalogEntry, 0, len(builtin)+len(overlay))
	idx := make(map[string]int, len(builtin))
	for _, e := range builtin {
		idx[strings.ToLower(e.Name)] = len(out)
		out = append(out, e)
	}
	for _, e := range overlay {
		key := strings.ToLower(e.Name)
		if i, ok := idx[key]; ok {
			out[i] = e
		} else {
			idx[key] = len(out)
			out = append(out, e)
		}
	}
	for i := range out {
		if out[i].Kind == "" {
			out[i].Kind = "text"
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}
