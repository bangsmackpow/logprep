# Log File Discovery and Catalog

`logprep` finds log files through three layers, in this order of priority (lower `priority` number =
processed and budgeted first):

1. **Built-in catalog** — 50 curated patterns for Windows and common application logs (section 2).
2. **Explicit scan folders** (`--scan`, GUI "Scan extra folders") — priority **85**.
3. **Overlay catalog** (`--catalog overlay.json`) — your own entries; default priority **150**.

In addition, the built-in catalog contains three **loose auto-discovery** entries at priority 300–302
(`*.log` anywhere under `%APPDATA%`, `%LOCALAPPDATA%`, `%ProgramData%`). They are skipped when
`--discover=false` / the GUI auto-discover checkbox is cleared.

Every discovered candidate is filtered by **modification time inside the collection window**
(`since ≤ mtime ≤ until`). Files are de-duplicated by canonical path: when two patterns match the same
file, the one with the lower priority number (more specific source) wins.

For the naming of artifacts under `logs/<code>/<name>` see [BUNDLE_FORMAT.md §3](BUNDLE_FORMAT.md#3-naming-rules).

## Contents

1. [Pattern syntax and matching](#1-pattern-syntax-and-matching)
2. [Built-in catalog](#2-built-in-catalog)
3. [Global exclusions](#3-global-exclusions)
4. [Loose auto-discovery](#4-loose-auto-discovery)
5. [Scan folders](#5-scan-folders)
6. [Reading and decoding rules](#6-reading-and-decoding-rules)
7. [Overlay catalog format](#7-overlay-catalog-format)
8. [Adding a new application](#8-adding-a-new-application)
9. [FAQ for catalog authors](#9-faq-for-catalog-authors)

---

## 1. Pattern syntax and matching

Patterns are Windows paths with glob wildcards and environment variables.

| Syntax | Meaning |
|---|---|
| `%VAR%` | Environment variable expansion (`%SystemRoot%`, `%LOCALAPPDATA%`, `%APPDATA%`, `%ProgramData%`, `%ProgramFiles%`, `%SystemDrive%`, `%TEMP%`, or any variable you define). If a variable is not set, the whole pattern is skipped silently. |
| `*` | Any characters within one path segment. |
| `?` | One character within a segment. |
| `**` | Zero or more directories (recursive walk). |
| literal segments | Matched case-insensitively on Windows. |

- Matching is **case-insensitive**, including wildcard segments (so `cbspersist_*.log` matches
  `CbsPersist_20261215.log` and `*.log` matches `B.TXT`-style uppercase extensions).
- A pattern **without** wildcards (e.g. `%SystemRoot%\MEMORY.DMP`) matches that single file if present.
- `**` walks skip the directories listed in section 3, reparse points/junctions/symlinks, and
  inaccessible directories silently.
- The **static root** (the directory part before the first wildcard or `**`) defines the relative path
  used to name artifacts: `…\ReportArchive\**\Report.wer` has root `…\ReportArchive`, so
  `AppCrash_foo\Report.wer` becomes parent `AppCrash_foo` + file `Report.wer`.

Run `logprep catalog` to print the table below, or `logprep catalog --json` for machine-readable output.

## 2. Built-in catalog

Columns: **Name** (catalog entry / `source` in the manifest), **Code** (folder under `logs/`),
**Category**, **Kind** (`text` artifacts are decoded and copied; `presence` entries only record the
file's path, size, and modification time), **Priority**, **Pattern**, **Description/Note**.

| Name | Code | Category | Kind | Priority | Pattern | Description / Note |
|---|---|---|---|---|---|---|
| `minidump` | `mini` | crash | presence | 5 | `%SystemRoot%\Minidump\*.dmp` | Kernel crash dump (binary — presence recorded only) |
| `memory-dmp` | `memdmp` | crash | presence | 5 | `%SystemRoot%\MEMORY.DMP` | Kernel crash dump (binary — presence recorded only) |
| `livekernel` | `livekrn` | crash | presence | 5 | `%SystemRoot%\LiveKernelReports\**\*.dmp` | Live kernel dump (binary — presence recorded only) |
| `crashdumps` | `crashd` | crash | presence | 5 | `%LOCALAPPDATA%\CrashDumps\*.dmp` | User-mode crash dump (binary — presence recorded only) |
| `wer-programdata` | `wer-pd` | wer | text | 10 | `%ProgramData%\Microsoft\Windows\WER\ReportArchive\**\Report.wer` | WER crash report (UTF-16 key/value text) |
| `wer-queue` | `wer-q` | wer | text | 10 | `%ProgramData%\Microsoft\Windows\WER\ReportQueue\**\Report.wer` | WER queued report (UTF-16 key/value text) |
| `wer-user-archive` | `wer-ua` | wer | text | 10 | `%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive\**\Report.wer` | WER crash report (UTF-16 key/value text) |
| `wer-user-queue` | `wer-uq` | wer | text | 10 | `%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue\**\Report.wer` | WER queued report (UTF-16 key/value text) |
| `panther` | `panther` | setup | text | 15 | `%SystemRoot%\Panther\**\*.log` | Setup, upgrade and feature-update logs: setupact.log, setuperr.log, unattendqc.log ... |
| `sysprep` | `sysprep` | setup | text | 15 | `%SystemRoot%\System32\Sysprep\Panther\*.log` | Sysprep logs |
| `setupapi` | `setupapi` | setup | text | 20 | `%SystemRoot%\INF\setupapi*.log` | Device/driver installation |
| `cbs` | `cbs` | windows | text | 25 | `%SystemRoot%\Logs\CBS\CBS.log` | Windows Update / component store servicing |
| `cbs-persist` | `cbs-p` | windows | text | 25 | `%SystemRoot%\Logs\CBS\CbsPersist_*.log` | Rotated CBS logs |
| `dism` | `dism` | windows | text | 25 | `%SystemRoot%\Logs\DISM\dism.log` | Deployment Image Servicing (DISM) |
| `windowsupdate` | `winupd` | windows | text | 30 | `%SystemRoot%\Logs\WindowsUpdate\*.log` | Windows Update logs |
| `mosetup` | `mosetup` | windows | text | 30 | `%SystemRoot%\Logs\MoSetup\*.log` | Modern Setup / upgrade logs |
| `netsetup` | `netsetup` | windows | text | 30 | `%SystemRoot%\Logs\NetSetup\*.log` | Network setup logs |
| `sih` | `sih` | windows | text | 30 | `%SystemRoot%\Logs\SIH\*.log` | Servicing Initiated Handler logs |
| `waasmedic` | `waas` | windows | text | 30 | `%SystemRoot%\Logs\waasmedic\*.log` | WaaS Medic logs |
| `measuredboot` | `mboot` | windows | text | 30 | `%SystemRoot%\Logs\MeasuredBoot\*.log` | Measured Boot logs |
| `reportingevents` | `repevt` | windows | text | 30 | `%SystemRoot%\SoftwareDistribution\ReportingEvents.log` | Windows Update ReportingEvents |
| `windowsupdate-etl` | `wu-etl` | windows | presence | 31 | `%SystemRoot%\Logs\WindowsUpdate\*.etl` | ETW trace (binary — presence recorded only) |
| `deliveryoptimization` | `delopt` | windows | text | 35 | `%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs\*.log` | Delivery Optimization logs |
| `defender` | `defend` | security | text | 40 | `%ProgramData%\Microsoft\Windows Defender\Support\*.log` | Defender antimalware / scan / update logs |
| `sccm` | `sccm` | enterprise | text | 40 | `%SystemRoot%\ccm\Logs\*.log` | SCCM / Configuration Manager client logs |
| `debug-logs` | `windbg` | windows | text | 42 | `%SystemRoot%\debug\*.log` | NetSetup.LOG, wlsetup.log, MRT.log, spupdsvc.log and similar |
| `security-logs` | `seclog` | security | text | 44 | `%SystemRoot%\security\logs\*.log` | Local security policy logs |
| `sql-errorlog` | `sql` | sql | text | 50 | `%ProgramFiles%\Microsoft SQL Server\*\MSSQL\Log\ERRORLOG*` | SQL Server ERRORLOG |
| `sql-agent` | `sqlagt` | sql | text | 50 | `%ProgramFiles%\Microsoft SQL Server\*\MSSQL\Log\SQLAGENT*.OUT` | SQL Server Agent logs |
| `iis-inetpub` | `iis` | iis | text | 55 | `%SystemDrive%\inetpub\logs\LogFiles\**\*.log` | IIS logs (inetpub) |
| `system32-logfiles` | `syslogs` | windows | text | 60 | `%SystemRoot%\System32\LogFiles\**\*.log` | IIS (W3SVC), Windows Firewall, DHCP, Hyper-V and other service logs |
| `temp-user` | `tmpu` | app | text | 70 | `%TEMP%\*.log` | User temp logs (installer / MSI logs) |
| `temp-system` | `tmps` | app | text | 71 | `%SystemRoot%\Temp\*.log` | System temp logs |
| `docker` | `docker` | app | text | 90 | `%LOCALAPPDATA%\Docker\log\**\*.log` | Docker Desktop logs |
| `chrome-debug` | `chrome` | app | text | 90 | `%LOCALAPPDATA%\Google\Chrome\User Data\chrome_debug.log` | Google Chrome debug log |
| `chrome-update` | `gupd` | app | text | 90 | `%LOCALAPPDATA%\Google\Update\*.log` | Google Update logs |
| `edge-debug` | `edge` | app | text | 90 | `%LOCALAPPDATA%\Microsoft\Edge\User Data\edge_debug.log` | Microsoft Edge debug log |
| `edge-update` | `eupd` | app | text | 90 | `%LOCALAPPDATA%\Microsoft\EdgeUpdate\Log\*.log` | Microsoft Edge Update logs |
| `teams-classic` | `teams` | app | text | 90 | `%APPDATA%\Microsoft\Teams\logs.txt` | Microsoft Teams (classic) logs |
| `teams-new` | `teamsn` | app | text | 90 | `%LOCALAPPDATA%\Packages\MSTeams_*\LocalCache\Local\Microsoft\MSTeams\Logs\*.log` | Microsoft Teams (new) logs |
| `slack` | `slack` | app | text | 92 | `%APPDATA%\Slack\logs\**\*.log` | Slack logs |
| `slack-txt` | `slackt` | app | text | 92 | `%APPDATA%\Slack\logs.txt` | Slack logs |
| `vscode` | `vscode` | dev | text | 100 | `%APPDATA%\Code\logs\**\*.log` | Visual Studio Code logs |
| `npm` | `npm` | dev | text | 110 | `%LOCALAPPDATA%\npm-cache\_logs\*.log` | npm debug logs (LocalAppData) |
| `npm-roaming` | `npmr` | dev | text | 110 | `%APPDATA%\npm-cache\_logs\*.log` | npm debug logs (AppData) |
| `windows-logs-other` | `wlogs` | windows | text | 200 | `%SystemRoot%\Logs\**\*.log` | Other logs under Windows\Logs |
| `windows-logs-txt` | `wlogs-t` | windows | text | 201 | `%SystemRoot%\Logs\**\*.txt` | Text logs under Windows\Logs |
| `appdata-discovery` | `appdata` | app | text | 300 | `%APPDATA%\**\*.log` | Discovered logs in %APPDATA% (loose) |
| `localappdata-discovery` | `localapp` | app | text | 301 | `%LOCALAPPDATA%\**\*.log` | Discovered logs in %LOCALAPPDATA% (loose) |
| `programdata-discovery` | `progdat` | app | text | 302 | `%ProgramData%\**\*.log` | Discovered logs in %ProgramData% (loose) |

Notes:

- Presence entries (`*.dmp`, `*.etl`) are never copied into `logs/`; they appear in `manifest.json`
  (`status: presence`, `kind: presence`) and in the digest's "Binary / presence-only artifacts" list.
- The loose entries are marked `"loose": true` in `logprep catalog --json` and are skipped by
  `--discover=false`.
- `.wer` files are UTF-16 key/value text and are decoded to UTF-8 like any other text log.
- Hyper-V, IIS, DHCP, firewall, and other service logs under `C:\Windows\System32\LogFiles\` are covered
  by `system32-logfiles`; `C:\Windows\Logs\**\*.log` catches servicing/other logs not listed explicitly.

## 3. Global exclusions

Directory names skipped during recursive walks (`**` and `--scan` folders) and loose discovery,
matched case-insensitively at any depth (the starting folder of an explicit pattern or scan root itself
is never skipped):

```text
winsxs                  installer               driverstore             $recycle.bin
system volume information   node_modules        .git                    cache
caches                  code cache              gpucache                dawncache
dawngraphitecache       grshadercache           shadercache             package cache
packages                assembly                servicing               microsoft.net
windowsapps             apprepository           webcache                inetcache
temporary internet files    indexeddb           leveldb                 local storage
session storage         service worker          local extension settings    sync data
shared_proto_db        blob_storage            databases
```

Also skipped:

- Any directory whose name ends with `.leveldb` (browser IndexedDB/Local Storage databases).
- Whole browser profile trees by path suffix: `\Google\Chrome\User Data`,
  `\Microsoft\Edge\User Data`, `\BraveSoftware\brave-browser\User Data`, `\Mozilla\Firefox\Profiles`
  (their browser `.log` files are LevelDB data; real debug logs are listed explicitly in the catalog).
- Reparse points / junctions / symlinks.
- Previously produced bundles: directories starting with `logprep-`, and directories matching
  `lp-<host>-<YYMMDD>-<HHMMSS>(-N)`.

Note that `packages` is skipped in recursive walks, but the explicit `teams-new` catalog entry still
reaches new Teams logs because it navigates `%LOCALAPPDATA%\Packages\MSTeams_*` literally.

## 4. Loose auto-discovery

When `--discover` is on (default, GUI checkbox checked), these entries run after the curated catalog:

| Name | Code | Pattern | Priority |
|---|---|---|---|
| `appdata-discovery` | `appdata` | `%APPDATA%\**\*.log` | 300 |
| `localappdata-discovery` | `localapp` | `%LOCALAPPDATA%\**\*.log` | 301 |
| `programdata-discovery` | `progdat` | `%ProgramData%\**\*.log` | 302 |

- Only files ending in `.log` (case-insensitive) modified inside the window are picked up.
- Because curated entries have lower priority numbers, a file matched by both the catalog and loose
  discovery is attributed to the curated entry (its title, code, and note).
- Typical loose finds: `%LOCALAPPDATA%\Temp\Diagnostics\...` Office diagnostic logs, vendor folders
  under ProgramData, updater logs, `%LOCALAPPDATA%\Temp\*.log`, and so on.
- Turn discovery off (`--discover=false`) when you want a fast, small, curated-only collection.

## 5. Scan folders

`--scan DIR` (repeatable, or comma/semicolon separated; GUI textarea one per line) walks `DIR`
recursively and collects files modified inside the window whose extension is in `--scan-ext`
(default `log,txt,out,wer,jsonl,ndjson,gz,zip`) or whose name contains `.log.` (rotated logs like
`app.log.1`). Global exclusions (section 3) apply.

- Source name / code: `scan-1`, `scan-2`, … in the order the folders are given.
- Priority: 85 (after Windows core logs, before common apps and loose discovery).
- Title: `Scanned folder: <absolute path>`; note: `Explicitly scanned folder`.
- Relative paths are preserved from the scanned root as parent/stem (flattened per
  [BUNDLE_FORMAT.md §3](BUNDLE_FORMAT.md#3-naming-rules)), e.g. `D:\Apps\MyService\logs\me\err.log`
  becomes `logs/scan-1/me-err.log`.
- Nonexistent or inaccessible roots are reported in `notes` (`scan root "X" is not an accessible
  directory`), not fatal.
- Files already claimed by a catalog entry with lower priority keep the catalog attribution; scan
  entries outrank loose discovery (300+).

## 6. Reading and decoding rules

Applied to every text candidate (`kind: text`):

| Step | Behavior |
|---|---|
| Window | `since ≤ mtime ≤ until` required at discovery. |
| Budget | Up to `--max-file-mb` (default 4 MiB) of text per file; total decoded text across files up to `--max-total-mb` (default 200 MiB). Remaining files become `status: skipped` once the total budget is exhausted. |
| Tail | Files larger than the per-file limit are read from `size − limit`; a partial first line is dropped. `truncated: true`. |
| Gzip (`.gz`) | Streamed decompression; only the last budget bytes are kept. Note: `gzip-compressed; N uncompressed bytes`. |
| Zip (`.zip`) | Text-like entries (`.log .txt .out .json .jsonl .ndjson .xml .csv .wer .lo_`) are decoded and concatenated with `----- zip entry: <name> -----` headers until the budget is used. Non-text, binary, or over-budget entries are counted in the note. |
| Encoding | UTF-16 LE/BE with BOM; UTF-16 LE/BE without BOM via NUL-byte distribution heuristic; UTF-8 with BOM; otherwise UTF-8 with invalid bytes replaced (`U+FFFD`) and NULs removed. Newlines: `\r\n`/`\r` → `\n`. |
| Binary detection | With a UTF-16/UTF-8 BOM or a UTF-16 NUL pattern, content is treated as text. Otherwise >3% control bytes (NUL, `<0x09`, `0x0E–0x1F`, `0x7F`) in the first 8 KiB marks the file `status: binary` (metadata only, no content copied). |
| Redaction | Secret patterns (and PII if enabled) applied to the decoded text before hashing and writing. |
| Locked files | Read errors (e.g. `The process cannot access the file because it is being used by another process`) are recorded as `status: error` with the OS message. |
| Empty | Whitespace-only or zero-byte files become `status: empty`. |
| Presence entries | Recorded with metadata only (`status: presence`); no read attempt. |

Binary files and presence entries do not count against the text budget.

## 7. Overlay catalog format

`--catalog overlay.json` loads a JSON file containing either an array of entries or
`{"entries": [...]}`. Entries with the same `name` as a built-in **replace** it; new names are appended.

```json
[
  {
    "name": "my-service",
    "code": "mysvc",
    "title": "My Service logs",
    "category": "app",
    "pattern": "%ProgramData%\\MyService\\logs\\**\\*.log",
    "kind": "text",
    "note": "Main service log; rotated daily",
    "priority": 30
  },
  {
    "name": "my-service-dumps",
    "code": "mysvcd",
    "title": "My Service crash dumps",
    "category": "crash",
    "pattern": "D:\\Apps\\MyService\\dumps\\*.dmp",
    "kind": "presence",
    "priority": 5
  }
]
```

| Field | Required | Default | Notes |
|---|---|---|---|
| `name` | yes | – | Slug (lowercased, non-alphanumerics → `-`); used as `source` in the manifest and to match built-ins. |
| `pattern` | yes | – | Path with `%ENV%`, `*`, `?`, `**`. In JSON, backslashes must be doubled (`\\`). |
| `code` | no | first 8–10 chars of slugified `name` | Short folder name under `logs/` (≤10 chars after slugify). |
| `title` | no | `name` | Human-readable title in manifest/digest. |
| `category` | no | `custom` | Free-text grouping label (`app`, `crash`, `windows`, …). |
| `kind` | no | `text` | `text` (decode and copy) or `presence` (metadata only). |
| `note` | no | – | Shown in manifest `note` and the digest presence list. |
| `priority` | no | `150` | Lower = processed/budgeted earlier. Built-ins use 5–302; scan folders 85. |
| `loose` | no | `false` | Marks a broad auto-discovery entry that is skipped by `--discover=false`. |

Validation: `name` and `pattern` are required; `kind` must be `text` or `presence`. A malformed overlay
does not abort collection — it is skipped and the reason is recorded in `notes` as
`catalog overlay ignored: …`.

A copy-ready sample lives at [examples/catalog-overlay.sample.json](../examples/catalog-overlay.sample.json).

## 8. Adding a new application

**Quick, one-off:** put the folder in the GUI "Scan extra folders" box or pass `--scan`:

```powershell
.\logprep.exe collect --days 3 --scan "D:\Apps\MyService\logs"
```

**Reusable, structured (recommended for apps you troubleshoot often):** create an overlay JSON and
pass it with `--catalog` (or keep it next to `logprep.exe` and always pass it):

```json
[
  {
    "name": "acme-erp",
    "code": "acme",
    "title": "ACME ERP logs",
    "category": "app",
    "pattern": "%ProgramData%\\ACME\\ERP\\logs\\**\\*.log",
    "note": "Application, integration, and background job logs",
    "priority": 60
  },
  {
    "name": "acme-erp-iis",
    "code": "acmeiis",
    "title": "ACME ERP web logs",
    "category": "iis",
    "pattern": "D:\\ACME\\ERP\\wwwroot\\logs\\*.log",
    "priority": 61
  }
]
```

Choose priority guidance:

| Band | Use for |
|---|---|
| 5–15 | crash dumps (presence), failure evidence you want first (minidumps, WER, app crash artifacts) |
| 20–60 | setup/servicing and other high-value Windows logs |
| 60–85 | important application logs (your own app) |
| 86–130 | secondary app/dev logs |
| 150 | overlay default |
| 200–302 | broad fills and loose discovery |

**Built-in catalog contribution:** add a `CatalogEntry` to `BuiltinCatalog` in
`internal/logfiles/catalog.go` (unique `Name`, short `Code`, `Pattern`, `Priority`, optional `Note`),
add a matching row to the table in this document, and run `go test ./...`. For presence-only binary
logs set `Kind: "presence"`. Keep codes ≤10 characters and patterns free of user-specific paths.

## 9. FAQ for catalog authors

- **Nothing matched.** The environment variable may be unset (pattern skipped silently), the files may
  be older/newer than the window (mtime filter), or the path is wrong. Try a one-day collection with a
  tight `--since` right after touching the log. Check `manifest.json → notes` for warnings.
- **A pattern is valid but a directory is huge.** Prefer a precise prefix over `%ProgramData%\**` style
  patterns; `**` walks are convenient but cost time proportional to the directory tree. Global
  exclusions already remove the worst offenders.
- **Zip/gz files older than the window are excluded.** Rotated archives usually keep their original
  mtime. Widen the window or scan the folder with `--since` set earlier.
- **Team/OneDrive/Chrome logs are missing.** Only their explicit debug/updater logs are in the catalog;
  browser profile data is deliberately excluded. Add an overlay pattern if you need a specific file.
- **Case sensitivity in JSON.** JSON escapes backslashes; use `\\` in `pattern`.
- **Overriding a built-in.** Give an overlay entry the built-in `name` (e.g. `cbs`) to replace its
  pattern, title, note, priority, or code.
- **How do I know which pattern matched?** `manifest.json → artifacts[].source` and `.title` identify
  the catalog entry for each file; `logprep catalog` lists all built-ins.
