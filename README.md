# logprep

**Windows log collector for AI-assisted troubleshooting.** `logprep` pulls the last *N* days of
Windows Event Log events, finds the other log files on a Windows machine, and writes everything into
one self-contained, agent-readable **bundle** (folder + ZIP) that you hand to ChatGPT, Gemini,
DeepSeek, or any other AI assistant together with a short description of your problem.

- **One static exe, zero dependencies.** Pure Go standard library; reads the Event Log through the
  native Windows Event Log API (`wevtapi.dll`). No PowerShell, no Python, no installer.
- **CLI + GUI in one binary.** Double-click `logprep.exe` (or run `logprep.exe gui`) for a simple
  local web UI that opens in your browser. Or use `logprep.exe collect ...` for scripting.
- **Built for error hunting.** Normalized event timeline, rule-based digest (error clusters,
  reboots/crashes/service failures/disk/NTFS/WHEA signals, per-file error-line highlights),
  ready-to-paste prompt, and chunked paste packs for chat AIs that only accept text.
- **Finds the other logs too.** A curated catalog of ~50 Windows and application log locations,
  loose auto-discovery under AppData/ProgramData, and `--scan` folders for anything else.
  Handles UTF-16, UTF-8, CRLF, `.gz` and `.zip` logs and flags binary files instead of dumping garbage.
- **Privacy-aware.** Secret-like values (passwords, tokens, API keys, private keys) are scrubbed by
  default; optional PII redaction masks emails, MAC and IPv4 addresses. Replacement counts are recorded
  in `manifest.json`.
- **Honest about gaps.** Works without administrator rights (it tells you and the AI what was skipped —
  the Security channel, protected channels/folders), and every truncation, binary artifact, and
  unreadable locked file is recorded in `manifest.json`, `digest.md`, and `START_HERE.md`.

## Documentation

| Document | What it covers |
|---|---|
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | GUI walkthrough, every field explained, CLI recipes, FAQ and troubleshooting |
| [docs/AI_AGENTS.md](docs/AI_AGENTS.md) | How to hand the bundle to ChatGPT / Gemini / DeepSeek / any agent, prompt anatomy, privacy checklist |
| [docs/BUNDLE_FORMAT.md](docs/BUNDLE_FORMAT.md) | Complete bundle specification: files, short-path naming rules, `manifest.json` schema, `events.jsonl`, digest rules, redaction, paste packs, ZIP layout |
| [docs/CATALOG.md](docs/CATALOG.md) | All 50 built-in log locations, discovery/exclusion rules, scan folders, overlay format, adding your own app logs |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Architecture, package layout, Windows API details, testing strategy, release steps, roadmap |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [SECURITY.md](SECURITY.md) | Privacy model, redaction scope, what a bundle can contain, reporting security issues |

---

## Quick start

### GUI (easiest)

1. Double-click `logprep.exe` (no arguments) — or run `logprep.exe gui`.
   A console window opens and your default browser loads the local UI (`http://127.0.0.1:<port>/`).
   Keep the console window open while you use the GUI; close it or press `Ctrl+C` to stop.
2. Describe the issue right in the form (all optional, all written into `prompt.md`):
   **Problem / symptom**, **When it started / recent changes**, and **Extra instructions for the AI**.
3. Choose the look-back days, sources, and (optionally) extra folders to scan. Click **Collect logs**.
4. When it finishes, click **Open folder** or **Download ZIP** and preview `START_HERE.md`,
   `digest.md`, `prompt.md`, `timeline.md`, and `manifest.json` right in the GUI.
5. Give your AI the bundle:
   - **File upload:** upload the ZIP (or the bundle folder), then send the text of `prompt.md`
     (your problem description is already in it) with a short message.
   - **Text-only chat:** paste `prompt.md`, then `paste/paste-01.md`, `paste-02.md`, … in order.

   If you left the issue fields blank, open `prompt.md` and replace the **Symptom / question**
   placeholder before sending. You can edit `prompt.md` afterwards in either case.

> **For full coverage run as administrator:** the Security event log and a number of operational
> channels/files are only readable with elevation. Right-click `logprep.exe` → **Run as administrator**
> (that opens the GUI elevated), or run `logprep.exe gui` / `logprep.exe collect` from an elevated
> PowerShell / Terminal. Without elevation logprep still collects everything it can and lists what was
> skipped.

### CLI

```powershell
# Build (Go 1.23+; developed with Go 1.27 on Windows 11)
go build -o logprep.exe .

# Last 3 days, everything, into .\lp-<host>-<YYMMDD>-<HHMMSS>\ and .zip
.\logprep.exe collect --days 3

# Inject your problem description straight into prompt.md
.\logprep.exe collect --days 3 --problem "Outlook closes when opening PDF attachments since Dec 16" `
  --context "Started after the Dec 16 update" --instructions "Give me reversible PowerShell steps"

# Pick an output name, scan a service's own log folder too
.\logprep.exe collect --days 7 --scan "D:\Apps\MyService\logs" --out .\case-1234

# Only errors/criticals in a specific window, classic channels only
.\logprep.exe collect --channels classic --levels error,critical --since "2026-12-18 08:00" --until "2026-12-18 12:00"

# Bundle exported .evtx files from another machine (no live channels)
.\logprep.exe collect --no-live --evtx C:\cases\other-pc --days 7 --out .\other-pc

# See every built-in log pattern
.\logprep.exe catalog
```

`logprep.exe` with **no arguments launches the GUI**. `logprep.exe help` prints the full flag reference.

---

## What you get: the bundle

```
lp-<HOST>-<YYMMDD>-<HHMMSS>/
  START_HERE.md      What this is, how to use it with an AI, collection summary, caveats
  prompt.md          Ready-to-send prompt — includes the problem/context/instructions you entered
  digest.md          Deterministic analysis: notable signals, error clusters, channel counts,
                     log-file highlights, presence-only artifacts, files not included, notes
  timeline.md        All collected events, oldest first, one line each:
                     <local time with offset> | <LEVEL> | <channel> | <provider> (<event id>) | <message>
  events.jsonl       The same events normalized as JSON Lines (full message + EventData + metadata)
  manifest.json      Machine-readable inventory: host/OS/user/elevation, window, options,
                     per-channel status (ok/empty/skipped/error), artifacts with SHA-256 and the
                     original path, truncation flags, redaction counts, prompt flags, paste packs, notes
  logs/<code>/<name> Decoded UTF-8 excerpts of discovered log files (short names, see below)
  paste/paste-NN.md  Chunked text packs (default 100 kB each, max 20) for paste-only AI chats
```

…plus a sibling `lp-<HOST>-<YYMMDD>-<HHMMSS>.zip` unless `--zip=false` / the ZIP box is unchecked.

**Short paths by design.** Windows still trips over the 260-character `MAX_PATH` limit in Explorer and
many unzip tools, so names are kept compact everywhere:

- Bundle folder: `lp-<host up to 16 chars>-<YYMMDD>-<HHMMSS>` (e.g. `lp-PC1-261218-114411`, ~25–30 chars).
- Log artifacts: `logs/<code>/<name>` where `<code>` is a ≤10-char source code (`cbs`, `wer-pd`,
  `localapp`, `tmpu`… `logprep catalog --json` lists every `code`) and `<name>` is a flattened, shortened filename of at
  most 44 characters for the stem plus a short extension. Identical names from different folders get a
  6-character hash suffix (`Report-a1b2c3.wer`). The complete bundle-relative path of any artifact stays
  under ~75 characters, so the zip extracts fine even into a fairly deep folder.
- Original full paths, the source entry, and SHA-256 are always in `manifest.json` (`original_path`),
  and `START_HERE.md` / `digest.md` reference the short `logs/...` path.

### How to use the bundle with an AI

1. Describe your problem in the GUI form (or with `--problem` / `--problem-file`, `--context`,
   `--instructions`, or by editing `prompt.md` afterwards). It is injected into the **My issue** section
   of `prompt.md`; `manifest.json → prompt` records which parts were included (not the text itself).
2. Upload the ZIP/folder (or paste `prompt.md` + paste packs) and send.
3. The prompt tells the assistant to start with `digest.md`, corroborate with `timeline.md` / `logs/` /
   `events.jsonl`, and return ranked root causes with evidence, a timeline, a safe resolution plan,
   verification steps, and open questions.

`events.jsonl` fields per line: `time` (UTC), `time_local`, `channel`, `level`, `level_value`,
`provider`, `event_id`, `record_id`, `computer`, `user`, `message`, `data` (`[{name,value}]`).

---

## How collection works

### Windows Event Log (`--events`, default on)

- Queries channels through `wevtapi.dll` using an XPath time + level filter
  (`*[System[(Level=…) and TimeCreated[...]]]`), so only matching events cross the API boundary.
- **Channels (`--channels auto`, default):** the five classic channels (System, Application, Security,
  Setup, ForwardedEvents) plus every **enabled** Administrative/Operational channel. Analytic/Debug
  channels are excluded. Use `--channels classic` or a comma-separated list to override;
  `--exclude-channels` skips channels by case-insensitive substring.
- **Levels (`--levels`):** default `critical,error,warning`; accepts `info`, `verbose`, or `all`.
- **Window:** `--days N` (default 3, ending now) or `--since` / `--until`
  (`YYYY-MM-DD HH:MM[:SS]`, `YYYY-MM-DD`, or RFC3339; a bare date for `--until` means end of that day).
- **Caps:** per channel keeps the **most recent** `--max-events-per-channel` (default 5000) matching
  events and flags `truncated`; `--max-events` (default 100000) caps the total, keeping the most
  severe/recent events. Both are recorded in the manifest and digest.
- **Messages** are rendered with the provider's message resources (`EvtFormatMessage`); for offline
  `.evtx` files from machines missing those resources, logprep falls back to `name=value` EventData.
- **Offline files:** `--evtx <file-or-folder>[,...]` adds exported `.evtx` files; `--no-live` skips live
  channels (useful for analyzing another PC's exported logs).
- **Access denied** channels (commonly `Security` without elevation) are recorded as `skipped` with a
  reason and listed in the digest; they never fail the run.

### Other log files (`--files`, default on)

1. **Built-in catalog** (`logprep catalog` lists all entries): crash dumps (presence only), WER
   `Report.wer` reports, Panther/setup/setupapi/Sysprep, CBS/DISM/Windows Update/MoSetup/NetSetup/SIH/
   WaaSMedic/MeasuredBoot/ReportingEvents/DeliveryOptimization, Defender, SCCM, `Windows\debug`,
   security policy logs, SQL Server ERRORLOG/Agent, IIS, `System32\LogFiles`, installer temp logs,
   Docker, Chrome/Edge debug & updater logs, Teams, Slack, VS Code, npm, and broad `Windows\Logs\**`.
2. **Loose auto-discovery (`--discover`, default on):** `*.log` files modified inside the window under
   `%APPDATA%`, `%LOCALAPPDATA%` and `%ProgramData%` (nonexistent are skipped). Heavy/junk trees are
   skipped: browser profile storage (IndexedDB/LevelDB/Local Storage/…, the whole Chrome/Edge `User Data`
   tree), caches, `Packages`, `node_modules`, `.git`, WinSxS, Installer, DriverStore, previous logprep
   bundles (`logprep-*` and `lp-<host>-<YYMMDD>-<HHMMSS>` folders), reparse points, etc. Full list in
   [docs/CATALOG.md](docs/CATALOG.md).
3. **Explicit scans (`--scan DIR`, repeatable):** recursive scan of the folder for files with
   `--scan-ext` extensions (default `log,txt,out,wer,jsonl,ndjson,gz,zip`, plus `*.log.*` rotations).
   Can be combined with the catalog; files are de-duplicated with the most specific source winning.
4. **Window + budget:** only files whose modification time is inside `[since, until]` are considered.
   Each text file contributes at most its **last** `--max-file-mb` (default 4 MiB); the total decoded
   text budget is `--max-total-mb` (default 200 MiB). Files are included in priority order (crash/WER/
   setup/servicing first, apps next, loose discovery last). Truncated files get a marker line and
   `truncated: true` in the manifest.
5. **Decoding:** UTF-16 LE/BE (BOM or NUL-pattern heuristic), UTF-8 (with/without BOM), CRLF→LF,
   lossy replacement of invalid bytes, `.gz` (streamed, tail-kept), `.zip` (text-like entries inside).
   Binary-looking files (control-byte heuristic) and binary catalog entries (`.dmp`, `.etl`) are
   recorded as `binary` / `presence` with metadata only — no garbage is copied into the bundle.
   Files that are locked by another process are recorded as `error` with the OS reason.
6. **Catalog overlay (`--catalog file.json`):** add or override patterns with your own JSON, see below.

### Digest (`digest.md`)

Deterministic rules, no LLM calls:

- **Collection summary** — host/OS, user and privilege level, window, totals, channels not collected,
  privilege gap, redaction summary, artifact counts.
- **Notable signals** — known crash/reboot/failure signatures: Kernel-Power 41, Kernel-General 12/13,
  EventLog 6005/6006/6008/6013, WER-SystemErrorReporting/BugCheck 1001, WHEA-Logger, Service Control
  Manager 7031/7034/7000/7009/7023/7024/7026/7043/7030, Application Error 1000, Application Hang 1002,
  .NET Runtime 1026, Windows Error Reporting 1000/1001, Resource-Exhaustion-Detector, Ntfs 55/50/98/140/137,
  Disk 7/11/51/153/157, volmgr 161, Kernel-PnP 219/441.
- **Event clusters** — events grouped by provider + event ID + normalized message signature (GUIDs,
  hex and numbers replaced), sorted by severity then count, with first/last seen and an example.
  Top `--max-clusters` (default 60) are shown.
- **Event counts by channel**, **channels not collected**, **log file highlights** (files with
  error-like lines first, showing line counts, error-like counts and the last few matching lines),
  **binary/presence-only artifacts**, **log files not included**, **collection notes**.

### Redaction

- `--redact` (default **true**): private-key blocks, URL `user:pass@`, `Bearer`/`Basic` credentials,
  `password|secret|token|api_key|access_key|…` key/value pairs, AWS access keys, JWTs, GitHub/OpenAI/
  Google/Slack-style tokens → replaced with `[REDACTED…]`. Applied to event messages, EventData values,
  and all decoded log file content (and therefore everything derived from them).
- `--redact-pii` (default false): also masks emails, MAC addresses and IPv4 addresses.
- Counts per rule are stored in `manifest.json → redaction`. Original file paths in the manifest are
  not scrubbed (they are needed for follow-up commands); the AI sees them in `START_HERE.md`/`digest.md`.
- Redaction is pattern-based: it catches obvious secrets, not every possible sensitive value. Review a
  bundle before sharing if it may contain confidential information.

---

## CLI reference

```
logprep                                   Launch the GUI (same as "logprep gui")
logprep gui [--addr 127.0.0.1:0] [--no-open]
logprep collect [flags]
logprep catalog [--json]
logprep version | help
```

| Flag | Default | Meaning |
|---|---|---|
| `--days N` | `3` | Look back N days (ignored when `--since` is set). |
| `--since TIME` / `--until TIME` | – / now | Explicit window. `YYYY-MM-DD HH:MM[:SS]`, `YYYY-MM-DD`, RFC3339. Bare date `until` = end of day. |
| `--out DIR` | `.\lp-<host>-<YYMMDD>-<HHMMSS>` | Bundle folder. If it exists, `-2`, `-3`, … is appended. |
| `--zip` | `true` | Also write `<out>.zip` (`--zip=false` to skip). |
| `--events` / `--files` | `true` / `true` | Collect Event Log events / log files. |
| `--discover` | `true` | Loose `*.log` auto-discovery under AppData/ProgramData. |
| `--no-live` | `false` | Skip live Event Log channels (with `--evtx`). |
| `--levels LIST` | `critical,error,warning` | `critical,error,warning,info,verbose` or `all`. |
| `--channels SPEC` | `auto` | `auto`, `classic`, or comma-separated channel names. |
| `--exclude-channels LIST` | – | Case-insensitive substrings of channel names to skip. |
| `--max-events-per-channel N` | `5000` | Keep the N most recent matching events per channel (`0` = unlimited). |
| `--max-events N` | `100000` | Total event cap; most severe/recent kept. |
| `--evtx PATHS` | – | Offline `.evtx` files/folders (comma-separated). |
| `--scan DIR` | – | Extra folder to scan (repeatable or comma-separated). |
| `--scan-ext LIST` | `log,txt,out,wer,jsonl,ndjson,gz,zip` | Extensions picked up in `--scan` folders. |
| `--catalog FILE` | – | JSON catalog overlay (extra/override patterns). |
| `--problem TEXT` | – | Problem/symptom description injected into `prompt.md`. |
| `--problem-file FILE` | – | Read the problem description from a text/markdown file (instead of `--problem`). |
| `--context TEXT` | – | Optional: when it started / recent changes (injected into `prompt.md`). |
| `--instructions TEXT` | – | Optional: extra instructions for the AI (injected into `prompt.md`). |
| `--redact` | `true` | Scrub secret-like values. |
| `--redact-pii` | `false` | Also mask emails, MACs, IPv4s. |
| `--max-file-mb N` | `4` | Per log file: keep the last N MiB. |
| `--max-total-mb N` | `200` | Total decoded log text budget. |
| `--paste-bytes N` | `100000` | Max bytes per `paste/paste-NN.md` chunk. |
| `--max-paste-packs N` | `20` | Max paste pack files. |
| `--max-clusters N` | `60` | Max event clusters in `digest.md`. |
| `--quiet` | `false` | Suppress progress output. |

Exit codes: `0` success, `1` collection/write failure, `2` bad usage.

---

## GUI

Step-by-step walkthrough, field reference, and troubleshooting: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

- Local-only web server on `127.0.0.1` (random free port by default; `--addr` to change) serving one
  embedded page. No CDN, no external requests, no telemetry. `--no-open` prevents launching the browser.
- **Issue box** at the top of the form: **Problem / symptom**, **When it started / recent changes**, and
  **Extra instructions for the AI**. Everything you type is written into the **My issue** section of
  `prompt.md` (and therefore into the paste packs) when the bundle is built; it goes through the same
  secret/PII redaction as the logs. Leave fields blank to keep the placeholder prompt instead.
- Fields: look-back days (with 1/3/7/14/30 chips), sources (Event Log, log files, auto-discovery),
  event levels, extra folders to scan, advanced options (output parent folder, ZIP toggle, custom
  since/until, size limits, privacy toggles, excluded channels).
- Progress is streamed by polling `/api/status`; when done you get summary stats, **Open folder**,
  **Download ZIP**, and tabs previewing `START_HERE.md`, `digest.md`, `prompt.md`, `timeline.md`
  (first 300 kB) and `manifest.json` (first 1.5 MB).
- Default output parent: `%USERPROFILE%\Documents\logprep\`.
- Endpoints (JSON, localhost only): `GET /api/defaults`, `POST /api/collect`, `GET /api/status`,
  `GET /api/preview?name=…`, `POST /api/open`, `GET /api/download`.

---

## Catalog overlay format (`--catalog overlay.json`)

A JSON array of entries (or `{"entries":[...]}`). An overlay entry with the same `name` as a built-in
replaces it. Missing `kind` = `text`; missing `priority` = `150`; missing `category` = `custom`.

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

- `pattern` supports `%ENV_VAR%` expansion, `*`, `?`, and `**` (recursive, case-insensitive), e.g.
  `%LOCALAPPDATA%\Vendor\App\Logs\*.log`, `%SystemRoot%\Logs\CBS\CBS.log`.
- `code` (optional) is the short folder name under `logs/` (≤10 chars, slugified); when omitted it is
  derived from `name` (first 8–10 characters).
- `kind: "presence"` records the file's path/size/mtime in the manifest/digest without copying content
  (for binary dumps/traces).
- Lower `priority` = processed and budgeted earlier. `"loose": true` marks a broad auto-discovery entry
  that is skipped when `--discover=false`.

---

## Limitations and notes

- **Windows only.** Event Log access is via `wevtapi.dll`; host info is read from the registry.
- **Not a whole-disk crawler.** Discovery is the curated catalog + `*.log` auto-discovery in
  AppData/ProgramData + explicit `--scan` folders. Use `--scan` for arbitrary trees (it still skips
  caches, browser storage, `node_modules`, etc.).
- **No elevation, no Security log.** Skipped channels and their reasons are listed for the AI, along
  with a note telling you to re-run as administrator for full coverage.
- **Binary artifacts are presence-only.** `.dmp` and `.etl` files are listed, not decoded or copied.
- **Artifact names are shortened for Windows paths.** Files under `logs/` use a short source code and a
  clipped, flattened file name (with a 6-char hash when two names collide); the original full path is
  always in `manifest.json → artifacts[].original_path`.
- **Very large logs are tailed.** Default 4 MiB per file (most recent content); adjust
  `--max-file-mb` / `--max-total-mb` if you need more. Event channels are capped to their most recent
  matching events.
- **Offline `.evtx` from another machine:** message rendering depends on provider metadata on the
  analyzing machine; when unavailable, logprep falls back to `name=value` EventData from the event XML.
- **Paste packs are bounded** (20 × 100 kB by default). For big collections they cover the prompt,
  digest and timeline (and not always the log files) — the ZIP/folder upload is the full-fidelity path.
- **Digest is an index, not a verdict.** It is deterministic keyword/cluster/signature logic; the AI is
  instructed to verify against raw events and log files.

---

## Development

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for architecture, the Windows Event Log API usage,
package responsibilities, testing strategy, and release steps. In short:

```
main.go                       CLI entry (collect, gui, catalog, version, help)
internal/model/               Normalized Event/Field types, level helpers, timeline formatting
internal/sysinfo/             Host/OS/elevation info (registry + token APIs)
internal/eventlog/            wevtapi.dll bindings, channel selection, XPath query, XML parsing, rendering
internal/logfiles/            Catalog, glob/env expansion, discovery, decoding, binary detection, gz/zip
internal/redact/              Secret / PII regex rules + counts
internal/digest/              Clustering, signal rules, digest.md generation
internal/bundle/              Bundle writer, manifest, prompt, START_HERE, paste packer, zip
internal/collector/           Orchestration, defaults, size budgeting, time/level parsing
internal/gui/                 Local HTTP server + embedded web/index.html
```

```powershell
go build -o logprep.exe .
go test ./...
go vet ./...
```

Pure Go standard library (`go.mod` has no requirements). Tested on Windows 11 (amd64) with Go 1.27;
the code targets Go 1.23+. CI (`.github/workflows/ci.yml`) runs `gofmt`, `go vet`, `go test ./...`,
and `go build` on `windows-latest`. The binary is not committed — build it with `go build -o logprep.exe .`.

Version: `0.2.0`.
