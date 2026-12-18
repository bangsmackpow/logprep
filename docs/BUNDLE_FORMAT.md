# Bundle Format Specification

This document describes everything `logprep` writes into a bundle: files, naming rules, formats,
schemas, limits, and redaction behavior. It reflects **logprep 0.2.0**.

## Contents

1. [Design goals](#1-design-goals)
2. [Folder layout](#2-folder-layout)
3. [Naming rules](#3-naming-rules)
4. [START_HERE.md](#4-start_heremd)
5. [prompt.md](#5-promptmd)
6. [digest.md](#6-digestmd)
7. [timeline.md](#7-timelinemd)
8. [events.jsonl](#8-eventsjsonl)
9. [manifest.json](#9-manifestjson)
10. [logs/ artifacts](#10-logs-artifacts)
11. [paste/ packs](#11-paste-packs)
12. [ZIP archive](#12-zip-archive)
13. [Redaction](#13-redaction)
14. [Budgets, truncation and gaps](#14-budgets-truncation-and-gaps)
15. [Compatibility](#15-compatibility)

---

## 1. Design goals

- **Agent-readable first.** A model with no prior context can open `START_HERE.md`, follow it to
  `prompt.md` and `digest.md`, and drill into `timeline.md`, `logs/`, and `events.jsonl`.
- **Deterministic.** The digest, clusters, signals, and highlights come from fixed rules. No LLM is
  called while building a bundle.
- **Path-length safe on Windows.** Every folder and file name is short so extraction stays well below
  the 260-character `MAX_PATH` limit.
- **Explicit about gaps.** Missing privileges, capped channels, truncated files, binary artifacts,
  unreadable files, and skipped files are all recorded, never silently dropped.
- **Shareable by default.** Secret-like values are scrubbed before anything is written.

## 2. Folder layout

```
lp-<HOST>-<YYMMDD>-<HHMMSS>/
  START_HERE.md
  prompt.md
  digest.md
  timeline.md
  events.jsonl
  manifest.json
  logs/
    <code>/
      <short-name>[.<ext>]
  paste/
    paste-01.md
    paste-02.md
    ...
lp-<HOST>-<YYMMDD>-<HHMMSS>.zip        (unless ZIP output is disabled)
```

| File | Always written | Purpose |
|---|---|---|
| `START_HERE.md` | yes | Orientation for humans and agents; collection summary; caveats. |
| `prompt.md` | yes | Ready-to-send prompt, optionally with the user's issue details injected. |
| `digest.md` | yes | Rule-based digest: signals, clusters, channel counts, log-file highlights. |
| `timeline.md` | yes | All collected events in chronological order, one line each. |
| `events.jsonl` | yes | Normalized events, one JSON object per line (empty file if no events). |
| `manifest.json` | yes | Machine-readable inventory and metadata. |
| `logs/...` | when text artifacts exist | Decoded UTF-8 excerpts of discovered log files. |
| `paste/paste-NN.md` | yes (at least one pack) | Chunked text packs for paste-only chats. |

`logs/` and `paste/` exist even when empty; presence-only and binary artifacts are never written as
files (they appear only in `manifest.json` and `digest.md`).

## 3. Naming rules

### 3.1 Bundle folder

```
lp-<host>-<YYMMDD>-<HHMMSS>
```

- `<host>`: characters `A-Z a-z 0-9 . _ -` from the computer name, trimmed of leading/trailing `-._`,
  clipped to 16 characters; `win` if nothing remains.
- `<YYMMDD>-<HHMMSS>`: local start time of the collection.
- Example: `lp-EE-DIAG-NB-24-261218-121527` (30 characters).
- If the folder already exists, `-2`, `-3`, … is appended (up to 999). The same name is used for the
  ZIP: `<bundle folder>.zip` in the same parent directory.
- CLI default parent: current directory. GUI default parent: `%USERPROFILE%\Documents\logprep`.

### 3.2 Artifact IDs under `logs/`

Every text artifact is stored at `logs/<code>/<name>` and referenced by that path (`id` in
`manifest.json`). The original path is `original_path` in the manifest and is never discarded.

- **`<code>`** — short source code of the catalog entry, at most 10 characters:
  - built-in entries define explicit codes (`cbs`, `wer-pd`, `localapp`, `tmpu`, `scan-1`, …);
  - overlay entries may set `"code"`; otherwise the slug of `name` is clipped to 8–10 characters;
  - slug = lowercase ASCII letters/digits separated by single dashes; empty → `logs`.
- **`<name>`** — built from the file's path relative to the pattern's static root:
  1. Each path segment is sanitized: characters `< > : " | ? * \ /` and control characters become `_`,
     then leading/trailing dots and spaces are trimmed (`..` → `_`).
  2. The last segment is split into `stem` and `ext` (`ext` is the extension including the dot). If the
     extension is shorter than 2 or longer than 8 characters, the whole segment is treated as the stem.
  3. If there is a meaningful parent folder, it is prefixed: `parent + "-" + stem`. Generic parent names
     (`log`, `logs`, `diagnostics`, `temp`, `tmp`) and a parent equal to the stem are ignored.
     Example: `ReportArchive\AppCrash_foo\Report.wer` → `AppCrash_foo-Report.wer`.
  4. `stem` is trimmed of `-_. ` and clipped to **44 characters** (no ellipsis).
  5. The ID is `logs/<code>/<stem><ext>`.
  6. **Collision:** if that ID is already used, the stem is clipped to 37 characters and a 6-hex-character
     hash is inserted: `stem + "-" + hash + ext`, where `hash = sha256(lowercase(cleaned original path))[:6]`
     in hex. On a further collision, `-2`, `-3`, … is appended.
- **Length bound:** `logs/` (5) + code (≤10) + `/` (1) + stem (≤44) + `-hash` (≤7) + ext (≤8) = **≤75
  characters**. Together with the ≤~31-character bundle folder, ZIP entries stay under ~110 characters.

Examples:

| Original path | ID |
|---|---|
| `C:\Windows\Logs\CBS\CBS.log` | `logs/cbs/CBS.log` |
| `C:\Windows\Logs\CBS\CbsPersist_20261215000000.log` | `logs/cbs-p/CBS-CbsPersist_20261215000000.log` |
| `C:\ProgramData\...\WER\ReportArchive\AppCrash_foo\Report.wer` | `logs/wer-pd/AppCrash_foo-Report.wer` |
| `C:\Users\me\AppData\Local\Temp\Diagnostics\EXCEL\Primary1797608984335060800_9AB016D3-40….log` | `logs/localapp/EXCEL-Primary1797608984335060800_9AB016D3-40.log` |
| `D:\apps\svc\logs\verbose.log` via `--scan` | `logs/scan-1/logs-verbose.log` |

## 4. START_HERE.md

Plain markdown, generated fresh for every bundle:

1. **Title** — `# logprep bundle — <host> — <local date/time with offset>` and a one-line description
   with host and OS.
2. **Start here** — three numbered steps:
   - give the AI the bundle: upload `<zip name>` or the folder, or paste `prompt.md` followed by
     `paste/paste-01.md`, `paste-02.md`, … in order;
   - if issue details were entered: "`prompt.md` already includes your …"; otherwise: replace the
     **Symptom / question** placeholder in `prompt.md`;
   - send it; the prompt explains how to use the other files and what to return.
3. **What is in this bundle** — table of each file/folder.
4. **Collection summary** — computer/OS, user and privilege, window, Event Log totals, truncation,
   log file counts and sizes, paste pack coverage, redaction summary, and (when provided) which issue
   parts were included in `prompt.md`.
5. **Caveats for the AI / analyst** — privilege caveat (standard user vs. elevated), truncation note,
   binary artifacts note, discovery scope note, timestamp note, determinism note.
6. **Collection notes** — the same strings as `manifest.json → notes` (caps, access denied summary,
   catalog overlay load, scan-root problems).

## 5. prompt.md

`prompt.md` is the message to send to the AI (with the bundle attached or the paste packs following).
It has three parts:

1. **Header and role** — "You are a senior Windows systems engineer and incident responder…" with
   pointers to `START_HERE.md` and `manifest.json`.
2. **`## My issue`** — either the default placeholder,

   ```markdown
   > **Symptom / question:** _<replace this line with what is going wrong, when it started, what you saw on screen, and any error text you already have>_
   ```

   or the injected user input, in this order and only for non-empty fields:

   ```markdown
   **Problem / question:**

   <problem text>

   **When it started / recent changes:**

   <context text>

   **Additional instructions for the AI:**

   <instructions text>
   ```

   If only `context`/`instructions` were given, the placeholder stays and those blocks follow it.
   Input is trimmed and embedded as-is (markdown allowed). Text passes through the active redaction
   rules before it is written (`--problem`, `--problem-file`, `--context`, `--instructions`, or the GUI
   issue fields).
3. **`## How to investigate`** — start with `digest.md`; use `timeline.md` / paste packs / `logs/` /
   `events.jsonl`; correlate by timestamp; state what to collect next if the bundle is truncated or
   missing something (for example the Security channel without elevation).
4. **`## What to return`** — ranked root causes with evidence, concise timeline, resolution plan with
   risks, verification steps, open questions.

Exact default text (also used verbatim by all paste packs):

```markdown
# AI troubleshooting prompt (logprep bundle)

You are a senior Windows systems engineer and incident responder. I collected Windows Event Log events and log files from my machine with a tool called logprep; the artifacts are in this bundle (`START_HERE.md` describes the layout, `manifest.json` is the machine-readable inventory).

## My issue

> **Symptom / question:** _<replace this line with what is going wrong, when it started, what you saw on screen, and any error text you already have>_

## How to investigate

1. Start with `digest.md`: ranked error clusters, notable crash/reboot/disk/NTFS/service-failure signals, channel counts, and per-file highlights.
2. Use `timeline.md` (or the `paste/paste-NN.md` packs) for chronological context, and `logs/...` for raw excerpts of the discovered log files. `events.jsonl` contains the complete normalized event records (full messages and EventData).
3. Correlate Event Viewer entries with the log files by timestamp. Prefer evidence over guesses.
4. If the bundle is truncated or something important is missing (for example the Security channel was skipped because logprep was not run as administrator), say what I should collect next and how.

## What to return

1. **Most likely root cause(s)** — ranked, each backed by concrete evidence (file, timestamp, provider, event ID, quoted line).
2. **Timeline of what happened** — concise and ordered.
3. **Resolution plan** — exact steps/commands (PowerShell where useful), safest first, with risks called out.
4. **Verification** — how to confirm the fix and what to watch in the logs afterwards.
5. **Open questions / missing data** — anything you still need from me.

Do not invent log entries. If the evidence is weak, label it as a hypothesis and suggest the next diagnostic step.
```

## 6. digest.md

Deterministic markdown, regenerated from the collected events and artifacts. Sections appear in this
order (empty sections are replaced by a short sentence rather than omitted).

### 6.1 Collection summary

- Computer, OS description (`<ProductName> <DisplayVersion>, build <Build>.<UBR>, <arch>`; Windows 11 is
  shown even though the registry `ProductName` still says "Windows 10"), collection time, user and
  privilege level.
- Window (local time) and day count.
- Redaction summary.
- Event Log: total, per-level counts (critical, error, warning, other), channels with matches, channels
  queried; total-cap truncation if applied; "Channels not collected" counts with up to six names and the
  "Privilege gap" note when channels were skipped for access denied and the run was not elevated.
- Log artifacts: included text files with included/original bytes, presence-only, truncated, empty,
  binary, unreadable, skipped.

### 6.2 Notable signals

Events matching a fixed rule table, in chronological order, as
``- `<local time>` **<label>** — <provider> (<event id>) · <channel>`` plus a `  > <message>` line
(whitespace collapsed, first 300 characters). Up to **200** signals are shown; the remainder is
counted. Rules (provider matching is case-insensitive):

| Provider | Event ID | Label |
|---|---|---|
| `Microsoft-Windows-Kernel-Power` | 41 | Unexpected shutdown (Kernel-Power 41) |
| `Microsoft-Windows-Kernel-General` | 12 | System started (Kernel-General 12) |
| `Microsoft-Windows-Kernel-General` | 13 | System shut down (Kernel-General 13) |
| `Microsoft-Windows-Kernel-Boot` | 29 | Boot (Kernel-Boot 29) |
| `EventLog` / `Microsoft-Windows-Eventlog` | 6005 | Event log service started — boot (EventLog 6005) |
| `EventLog` / `Microsoft-Windows-Eventlog` | 6006 | Event log service stopped — clean shutdown (EventLog 6006) |
| `EventLog` / `Microsoft-Windows-Eventlog` | 6008 | Unexpected shutdown (EventLog 6008) |
| `EventLog` / `Microsoft-Windows-Eventlog` | 6013 | Uptime report (EventLog 6013) |
| `BugCheck` / `Microsoft-Windows-WER-SystemErrorReporting` | 1001 | Blue screen / bugcheck (WER-SystemErrorReporting 1001) |
| `Microsoft-Windows-WHEA-Logger` | any | Hardware error (WHEA-Logger `<id>`) |
| `Service Control Manager` | 7031 | Service crashed (SCM 7031) |
| `Service Control Manager` | 7034 | Service terminated unexpectedly (SCM 7034) |
| `Service Control Manager` | 7000, 7009, 7023, 7024, 7026, 7043, 7030 | Service failure (SCM `<id>`) |
| `Application Error` | 1000 | Application crash (Application Error 1000) |
| `Application Hang` | 1002 | Application hang (Application Hang 1002) |
| `.NET Runtime` | 1026 | .NET runtime unhandled exception (.NET Runtime 1026) |
| `Windows Error Reporting` | 1000, 1001 | Windows Error Reporting (WER `<id>`) |
| `Microsoft-Windows-Resource-Exhaustion-Detector` | any | Resource exhaustion (Resource-Exhaustion-Detector `<id>`) |
| `Ntfs` | 55, 50, 98, 140, 137 | NTFS corruption/error (Ntfs `<id>`) |
| `Disk` | 7, 11, 51, 153, 157 | Disk error (Disk `<id>`) |
| `volmgr` | 161 | Crash dump initialization failed (volmgr 161) |
| `Microsoft-Windows-Kernel-PnP` | 219, 441 | Driver failed to load (Kernel-PnP `<id>`) |

### 6.3 Event clusters

Events are grouped by `provider (lowercased) | event id | normalized message`, where the message
signature is produced by lowercasing, replacing GUIDs with `{guid}`, `0x…` hex numbers with `{hex}`,
remaining digit runs with `#`, collapsing whitespace, and keeping the first 220 characters.

Clusters are sorted by: most severe level first (critical, error, warning, info, verbose), then event
count descending, then most recent occurrence, then provider/event ID. The top **`--max-clusters`**
(default 60) are rendered:

```markdown
### 1. ERROR — Service Control Manager (Event ID 7031) — 12 events
- Channel(s): System · First: 2026-12-18 09:12:33 · Last: 2026-12-18 11:40:02
- Example (`2026-12-18 09:12:33`, record 123456):
  > The Print Spooler service terminated unexpectedly. …
```

The example is the earliest event at the cluster's most severe level; its message is collapsed to one
line and clipped to 600 characters. A trailing line reports how many clusters were not shown.

### 6.4 Event counts by channel

Markdown table of channels with at least one event: Critical, Error, Warning, Other, Total, Last event.
Sorted by total descending, then name.

### 6.5 Channels not collected

Only when non-empty: table of channels with status `skipped` or `error` and their reason (e.g.
`access denied — needs administrator`, `channel not found or disabled`, `EvtNext: …`).

### 6.6 Log file highlights

- Text artifacts with at least one error-like line come first (in source-priority order), then the
  remaining text artifacts in priority order; at most **40** are shown. A note above the list explains
  the ordering.
- Per artifact: bundle ID and title; a bullet with original path, modification time, original size
  (and `(showing last N)` when truncated), encoding, line count, error-like line count; then the **last
  up to 6** error-like lines (each clipped to 240 characters) or "No error-like keywords matched in
  this file."
- Error-like lines are detected by case-insensitive keyword search for: `error`, `fatal`, `critical`,
  `fail`, `exception`, `panic`, `crash`, `denied`, `timeout`, `timed out`, `timed-out`.

### 6.7 Binary / presence-only artifacts

List of presence-only artifacts: original path, size, modification time, note. Not copied into `logs/`.

### 6.8 Log files not included

When non-empty (statuses `error`, `skipped`, `binary`): up to **40** entries with reason; the rest is
counted and pointed to `manifest.json`.

### 6.9 Collection notes

Same bullet list as `manifest.json → notes`.

## 7. timeline.md

```text
# logprep event timeline — <host>
# Window: <since local> → <until local>
# Events: <N> (critical a, error b, warning c, other d)
# Format: <local time with UTC offset> | <LEVEL> | <channel> | <provider> (<event id>) | <message>
2026-12-18T09:12:33.123-06:00 | ERROR | System | Service Control Manager (7031) | The Print Spooler service terminated unexpectedly.
```

- One line per event, oldest first (ties: channel, then record ID).
- Time format: `YYYY-MM-DDTHH:MM:SS.mmm±HH:MM` in the collecting machine's local timezone.
- Level is upper-case (`CRITICAL`, `ERROR`, `WARNING`, `INFO`, `VERBOSE`).
- Message is whitespace-collapsed to one line and clipped to 1,200 characters with `…`; an empty
  message is rendered as `(no message text)`.
- Messages and EventData are already redacted.

## 8. events.jsonl

One JSON object per line, UTF-8, LF endings; no wrapper, no trailing comma. Full messages (not clipped)
and all EventData fields are preserved. Events are in the same order as `timeline.md`.

| Field | Type | Notes |
|---|---|---|
| `time` | string | UTC, `2006-01-02T15:04:05.000Z` (millisecond precision). |
| `time_local` | string | Local time with offset, `2006-01-02T15:04:05.000-07:00`. |
| `channel` | string | Event Log channel name from the event XML (for `.evtx` files too). |
| `level` | string | `critical`, `error`, `warning`, `info`, `verbose` (mapped from Windows level 1–5; 0/unknown → `info`). |
| `level_value` | number | Original Windows level value (1–5, 0 = LogAlways). |
| `provider` | string | Provider name (GUID if the name is missing). |
| `event_id` | number | Event ID. |
| `record_id` | number | Event record ID. |
| `computer` | string | Omitted if empty. |
| `user` | string | Security user SID (e.g. `S-1-5-18`); omitted if absent. |
| `message` | string | Rendered message (or EventData fallback); redacted; newlines normalized to `\n`. |
| `data` | array | Optional `[{ "name": "...", "value": "..." }]`; `name` omitted for unnamed data. |

Example line:

```json
{"time":"2026-12-18T15:12:33.123Z","time_local":"2026-12-18T09:12:33.123-06:00","channel":"System","level":"error","level_value":2,"provider":"Service Control Manager","event_id":7031,"record_id":123456,"computer":"PC1","user":"S-1-5-18","message":"The Print Spooler service terminated unexpectedly.  It has done this 3 time(s).","data":[{"name":"param1","value":"Print Spooler"},{"name":"param2","value":"3"}]}
```

## 9. manifest.json

UTF-8 JSON, 2-space indentation, trailing newline. Optional fields with empty values are omitted
(`omitempty`). Consumers should ignore unknown fields.

### 9.1 Top-level object

| Field | Type | Description |
|---|---|---|
| `tool` | object | `{"name":"logprep","version":"0.2.0"}`. |
| `collected_at` | string | RFC3339 with local offset (start of collection). |
| `host` | string | Computer name. |
| `user` | string | `DOMAIN\user` running the collection. |
| `elevated` | boolean | Whether the process token was elevated (administrator). |
| `os` | object | `product`, `display_version`, `build`, `ubr`, `edition_id`, `arch` (strings, may be omitted; `arch` is the Go arch, e.g. `amd64`). |
| `timezone` | string | Go local zone name (e.g. `Central Standard Time`). |
| `window` | object | `since`, `until` (UTC RFC3339), `since_local`, `until_local` (RFC3339 with offset), `days` (whole days, rounded; `--since` custom windows report the rounded length), `timezone`. |
| `options` | object | Effective options (see 9.2). |
| `event_log` | object | Event Log summary (see 9.3). |
| `artifacts` | array | One object per discovered log file or presence artifact (see 9.4). `[]` if files were not collected. |
| `redaction` | object | `secrets_enabled`, `pii_enabled`, `replacements` (total), `by_rule` (map rule name → count; omitted when zero). |
| `prompt` | object | `problem_included`, `context_included`, `instructions_included` (booleans; the issue text itself is not stored here). |
| `totals` | object | `events`, `text_artifacts`, `presence_artifacts`, `artifact_bytes_included`, `artifact_bytes_original`, `truncated_artifacts`, `paste_packs`, `paste_covered_files`, `paste_total_files`, `paste_truncated`. |
| `paste_packs` | array | `[{ "file": "paste/paste-01.md", "bytes": 99811 }, …]`. |
| `zip_file` | string | File name of the ZIP archive (omitted when no ZIP was written). |
| `notes` | array | Collection notes (caps, access-denied summary, catalog overlay, scan-root problems); omitted when empty. |
| `files` | array | Fixed list of bundle members: `START_HERE.md`, `prompt.md`, `digest.md`, `timeline.md`, `events.jsonl`, `manifest.json`, `logs/`, `paste/`. |

### 9.2 `options`

| Field | Type | Notes |
|---|---|---|
| `days` | number | Effective window length in days. |
| `include_events`, `include_files` | boolean | Sources enabled. |
| `discover` | boolean | Loose auto-discovery enabled. |
| `levels` | array of strings | Effective event levels; `["all"]` when no level filter was applied. |
| `channels` | string | `auto`, `classic`, or the comma-separated channel list. |
| `exclude_channels` | array | Omitted when empty. |
| `evtx_inputs` | array | Offline `.evtx` inputs. Omitted when empty. |
| `no_live` | boolean | Omitted when false. |
| `scan_roots` | array | Extra scan folders. Omitted when empty. |
| `scan_extensions` | array | Extensions for scan folders. Omitted when not set (GUI). |
| `catalog_overlay` | string | Overlay file path. Omitted when empty. |
| `redact_secrets`, `redact_pii` | boolean | Redaction mode. |
| `max_events_per_channel` | number | Per-channel event cap (0 = unlimited). |
| `max_events` | number | Total event cap. |
| `max_file_bytes` | number | Per-file tail budget in bytes. |
| `max_total_bytes` | number | Total decoded text budget in bytes. |
| `max_clusters` | number | Clusters shown in `digest.md`. |
| `paste_bytes` | number | Max bytes per paste pack. |
| `max_paste_packs` | number | Max paste pack files. |

### 9.3 `event_log`

| Field | Type | Notes |
|---|---|---|
| `total` | number | Events in `events.jsonl`. |
| `levels` | object | Counts keyed by level name (`critical`, `error`, `warning` always present; others when they occur). |
| `channels_with_events` | number | Channels/files with at least one collected event. |
| `channels_queried` | number | Channels/files attempted. |
| `truncated` | boolean | True if the total event cap dropped events. |
| `dropped_by_total_cap` | number | Events dropped by the total cap; omitted when zero. |
| `channels` | array | One entry per queried channel/file (see below). `[]` when Event Log collection was disabled. |

Channel entry:

| Field | Type | Notes |
|---|---|---|
| `name` | string | Channel name, or `file:<basename>` for offline `.evtx` files. |
| `kind` | string | `live` or `file`. |
| `status` | string | `ok` (events collected), `empty` (queried, no matching events), `skipped` (access denied / not found / disabled), `error` (other API failure). |
| `events` | number | Events collected from this channel. |
| `truncated` | boolean | Per-channel cap was hit. |
| `note` | string | Omitted when empty. E.g. `capped at 5000 most recent matching events`, `access denied — needs administrator`, `N event(s) could not be parsed/rendered`, `EvtNext: …`. |

### 9.4 `artifacts[]`

| Field | Type | Notes |
|---|---|---|
| `id` | string | Bundle-relative path, e.g. `logs/cbs/CBS.log` (see naming rules). |
| `source` | string | Catalog entry name (`cbs`, `wer-programdata`, `scan-1`, `localappdata-discovery`, …). |
| `title` | string | Human-readable source title (e.g. `Component-Based Servicing (CBS)`). |
| `category` | string | `windows`, `setup`, `crash`, `wer`, `security`, `enterprise`, `sql`, `iis`, `app`, `dev`, `scan`, `custom`. |
| `original_path` | string | Full original path on the machine (not scrubbed). |
| `modified` | string | File modification time (RFC3339 with local offset). |
| `original_size` | number | Size in bytes on disk. |
| `included_bytes` | number | Length in bytes of the UTF-8 text written (after decoding and redaction); 0 when not included. |
| `truncated` | boolean | Content was tail-limited (per-file budget, gzip/zip budget, or remaining total budget). |
| `encoding` | string | `utf-8`, `utf-8-bom`, `utf-16le`, `utf-16be`, `zip`, `binary`; omitted for presence/empty/skipped. |
| `kind` | string | `text` or `presence`. |
| `status` | string | `included` (written under `logs/`), `empty` (no text content), `binary` (binary content detected, not copied), `presence` (binary artifact recorded only), `error` (read failed; see `error`), `skipped` (size budget exhausted before reading). |
| `note` | string | Catalog note plus content note (gzip/zip details, "binary content — not treated as text", "empty file — no content included", presence description), joined with `; `. Omitted when empty. |
| `error` | string | OS error message for `error`, or budget message for `skipped`. Omitted otherwise. |
| `sha256` | string | Hex SHA-256 of the included UTF-8 text (after redaction). Omitted when nothing was included. |
| `lines` | number | Line count of the included text. Omitted when 0. |
| `error_like_lines` | number | Count of error-like lines in the included text. Omitted when 0. |

### 9.5 Example (abridged)

```json
{
  "tool": { "name": "logprep", "version": "0.2.0" },
  "collected_at": "2026-12-18T12:15:27.4821337-06:00",
  "host": "PC1",
  "user": "CORP\\alice",
  "elevated": false,
  "os": {
    "product": "Windows 11 Pro",
    "display_version": "25H2",
    "build": "26300",
    "ubr": "10248",
    "edition_id": "Professional",
    "arch": "amd64"
  },
  "timezone": "Central Standard Time",
  "window": {
    "since": "2026-12-17T18:15:27Z",
    "until": "2026-12-18T18:15:27Z",
    "since_local": "2026-12-17T12:15:27-06:00",
    "until_local": "2026-12-18T12:15:27-06:00",
    "days": 1,
    "timezone": "Central Standard Time"
  },
  "options": {
    "days": 1,
    "include_events": true,
    "include_files": true,
    "discover": true,
    "levels": ["critical", "error", "warning"],
    "channels": "auto",
    "redact_secrets": true,
    "redact_pii": false,
    "max_events_per_channel": 5000,
    "max_events": 100000,
    "max_file_bytes": 4194304,
    "max_total_bytes": 209715200,
    "max_clusters": 60,
    "paste_bytes": 100000,
    "max_paste_packs": 20
  },
  "event_log": {
    "total": 3178,
    "levels": { "critical": 0, "error": 1444, "warning": 1734 },
    "channels_with_events": 27,
    "channels_queried": 449,
    "truncated": false,
    "channels": [
      { "name": "System", "kind": "live", "status": "ok", "events": 78, "truncated": false },
      { "name": "Security", "kind": "live", "status": "skipped", "events": 0, "truncated": false, "note": "access denied — needs administrator" },
      { "name": "Microsoft-Windows-WMI-Activity/Operational", "kind": "live", "status": "ok", "events": 400, "truncated": true, "note": "capped at 400 most recent matching events" }
    ]
  },
  "artifacts": [
    {
      "id": "logs/cbs/CBS.log",
      "source": "cbs",
      "title": "Component-Based Servicing (CBS)",
      "category": "windows",
      "original_path": "C:\\Windows\\Logs\\CBS\\CBS.log",
      "modified": "2026-12-18T11:11:29.1182934-06:00",
      "original_size": 9227468,
      "included_bytes": 4194127,
      "truncated": true,
      "encoding": "utf-8",
      "kind": "text",
      "status": "included",
      "note": "Windows Update / component store servicing",
      "sha256": "9f2c…",
      "lines": 27059,
      "error_like_lines": 40
    },
    {
      "id": "logs/mini/121526-12345-01.dmp",
      "source": "minidump",
      "title": "Windows kernel crash dumps (Minidump)",
      "category": "crash",
      "original_path": "C:\\Windows\\Minidump\\121526-12345-01.dmp",
      "modified": "2026-12-15T09:03:00-06:00",
      "original_size": 1258291,
      "included_bytes": 0,
      "truncated": false,
      "kind": "presence",
      "status": "presence",
      "note": "Kernel crash dump (binary — presence recorded only)"
    }
  ],
  "redaction": { "secrets_enabled": true, "pii_enabled": false, "replacements": 76, "by_rule": { "key_value_secret": 76 } },
  "prompt": { "problem_included": true, "context_included": false, "instructions_included": false },
  "totals": {
    "events": 3178,
    "text_artifacts": 199,
    "presence_artifacts": 16,
    "artifact_bytes_included": 123456789,
    "artifact_bytes_original": 543210987,
    "truncated_artifacts": 8,
    "paste_packs": 20,
    "paste_covered_files": 0,
    "paste_total_files": 199,
    "paste_truncated": true
  },
  "paste_packs": [{ "file": "paste/paste-01.md", "bytes": 99811 }],
  "zip_file": "lp-PC1-261218-121527.zip",
  "notes": ["Not running elevated: 46 Event Log channel(s) were skipped for access denied (see \"Channels not collected\"). Re-run as administrator for full coverage."],
  "files": ["START_HERE.md", "prompt.md", "digest.md", "timeline.md", "events.jsonl", "manifest.json", "logs/", "paste/"]
}
```

## 10. logs/ artifacts

- Only artifacts with `status: included` are written; the file content is the decoded UTF-8 text
  (newlines normalized to LF, redaction applied).
- **Truncation marker.** When `truncated` is true, the file starts with:

  ```text
  [logprep: truncated — showing the last <included size> of <original size> of the original file; older content omitted]

  ```

  followed by the kept tail (starting on a line boundary where possible). `<included size>` is the
  redacted UTF-8 byte count; `<original size>` is the on-disk size. For `.gz` inputs the note field
  records the uncompressed byte count (`gzip-compressed; N uncompressed bytes`), and the tail is of the
  decompressed text.
- **Gzip** (`.gz`): decompressed as a stream; only the last budget bytes are kept; `encoding` describes
  the decompressed text (`utf-8`, `utf-16le`, …); `original_path`/`original_size` refer to the `.gz`
  file.
- **Zip** (`.zip`): text-like entries (`.log .txt .out .json .jsonl .ndjson .xml .csv .wer .lo_`) are
  decoded and concatenated with separators, until the byte budget is exhausted:

  ```text
  ----- zip entry: inner.log -----
  <decoded entry text>
  ```

  Non-text or over-budget entries are counted in `note`; `encoding` is `zip`; binary-looking entries are
  skipped.
- **Decoding:** UTF-16 LE/BE with BOM, UTF-16 LE/BE detected by NUL-byte distribution, UTF-8 with BOM,
  otherwise UTF-8 with invalid bytes replaced by `U+FFFD` and NULs removed. `\r\n` and `\r` become `\n`.
- **Binary detection:** before decoding, content with an UTF-16/UTF-8 BOM or UTF-16 NUL pattern is
  treated as text; otherwise more than 3% control bytes (NUL, `< 0x09`, `0x0E–0x1F`, `0x7F`) in the
  first 8 KiB classifies the content as `binary` (recorded, not written).

## 11. paste/ packs

Paste packs are optional-friendly text chunks for chat interfaces that only accept pasted text.

- **Sections**, in order: `prompt.md` (the customized prompt), `digest.md`, `timeline.md`, then every
  included text artifact in priority order as `log file: <original_path>  [<id>]`.
- **Packing:** sections are appended line by line into packs of at most `--paste-bytes` bytes (default
  100,000; the pack header is extra). A line longer than the limit is hard-split. At most
  `--max-paste-packs` (default 20) packs are written; packing stops when the next pack would exceed the
  cap.
- **Format:** each pack starts with a header comment, followed by section markers:

  ```markdown
  <!-- logprep paste pack 1 of 3 | host PC1 | 2026-12-17 12:15:27 -06:00 → 2026-12-18 12:15:27 -06:00 -->

  <!-- ===== prompt.md ===== -->
  …

  <!-- ===== digest.md ===== -->
  …

  <!-- ===== log file: C:\Windows\Logs\CBS\CBS.log  [logs/cbs/CBS.log] ===== -->
  …
  ```

- **Coverage:** `totals.paste_covered_files` counts text artifacts that were written completely into the
  packs; `paste_total_files` is the number of included text artifacts. `paste_truncated` is true when
  the pack cap prevented at least one text artifact from being fully covered. Packs are filled in the
  order above, so on large collections the packs often contain only the prompt, digest, and part of the
  timeline. `START_HERE.md` states the coverage in plain language.
- Pack files are plain text/UTF-8; `manifest.json → paste_packs` lists name and byte size.

## 12. ZIP archive

- Written next to the bundle folder as `<bundle folder>.zip` (unless ZIP output is disabled).
- Standard Deflate ZIP; one top-level folder named after the bundle folder; entries use forward slashes
  and simulate the folder tree (`lp-PC1-261218-121527/START_HERE.md`, `…/logs/cbs/CBS.log`, …).
- Contains every file written to the bundle folder, including `manifest.json` itself. It does not
  contain binary/presence artifacts (they are only described in `manifest.json`).
- Because folder and artifact names are short, entry names stay under ~110 characters.

## 13. Redaction

Applied to event messages, EventData values, all decoded log text (and summaries derived from them),
and user-supplied issue text, in this order. Counts are recorded in `manifest.json → redaction`.

**Secrets** (`--redact`, default on):

| Rule name | Matches (case-insensitive where noted) | Replacement |
|---|---|---|
| `private_key_block` | `-----BEGIN [A-Z0-9 ]*PRIVATE KEY----- … -----END [A-Z0-9 ]*PRIVATE KEY-----` (dot matches newlines) | `[REDACTED_PRIVATE_KEY]` |
| `url_userinfo` | `scheme://user:pass@` | `scheme://[REDACTED]@` |
| `auth_scheme` | `bearer` or `basic` followed by 8+ token characters `[A-Za-z0-9._~+/=-]` | `<scheme> [REDACTED]` |
| `key_value_secret` | key names `password`, `passwd`, `pwd`, `passphrase`, `secret`, `client secret/_secret/-secret`, `api key/_key`, `apikey`, `access key/_key`, `auth token`, `access token`, `refresh token`, `token`, `private key/_key`, optionally quoted, followed by `:` or `=` | key + separator + `[REDACTED]` |
| `aws_access_key` | `AKIA…` / `ASIA…` + 16 uppercase alphanumerics | `[REDACTED_AWS_KEY]` |
| `jwt` | `eyJ…` + `.` + base64url + `.` + base64url | `[REDACTED_JWT]` |
| `github_token` | `gh[pousr]_` + 20+ alphanumerics | `[REDACTED_TOKEN]` |
| `openai_key` | `sk-` + 20+ of `[A-Za-z0-9_-]` | `[REDACTED_TOKEN]` |
| `google_api_key` | `AIza` + 30+ of `[A-Za-z0-9_-]` | `[REDACTED_TOKEN]` |
| `slack_token` | `xox[baprs]-` + 10+ of `[A-Za-z0-9-]` | `[REDACTED_TOKEN]` |

**PII** (`--redact-pii`, default off):

| Rule name | Matches | Replacement |
|---|---|---|
| `email` | `local@domain.tld` | `[EMAIL]` |
| `mac` | six hex pairs separated by `:` or `-` | `[MAC]` |
| `ipv4` | dotted quad `a.b.c.d` | `[IP]` |

Notes:

- Redaction is pattern-based and best-effort; it does not find every possible sensitive value.
- Paths in `manifest.json` (`original_path`, `scan_roots`, `catalog_overlay`) are **not** scrubbed; they
  are needed for follow-up commands. Host, user, and domain names are also preserved.
- Redaction can change byte counts: `included_bytes` is the size of the redacted text.
- `digest.md`, `timeline.md`, `events.jsonl`, `logs/`, `paste/`, and `prompt.md` all contain only
  redacted text. `manifest.json` records counts, not the replaced values.

## 14. Budgets, truncation and gaps

| Limit | Flag (CLI) | Default | Behavior when hit |
|---|---|---|---|
| Per-channel events | `--max-events-per-channel` | 5,000 | Most recent matching events kept; channel `truncated: true`, note `capped at N most recent matching events`. |
| Total events | `--max-events` | 100,000 | Most severe events first, then most recent; `event_log.truncated: true`, `dropped_by_total_cap`; note added. Output re-sorted chronologically. |
| Per-file text | `--max-file-mb` | 4 MiB | Tail kept from a line boundary; `truncated: true`; marker line in the file; `(showing last …)` in the digest. |
| Total log text | `--max-total-mb` | 200 MiB | Remaining files marked `status: skipped` with budget error; boundary file may be truncated further. |
| Paste pack size | `--paste-bytes` | 100,000 | More packs (up to the pack cap); long lines hard-split. |
| Paste packs | `--max-paste-packs` | 20 | Packing stops; `paste_truncated` and coverage fields explain what is missing. |
| Digest clusters | `--max-clusters` | 60 | Additional clusters counted; pointer to `events.jsonl` / `timeline.md`. |

Gaps that are always recorded (never fatal):

- Channels skipped or errored → `event_log.channels[].status/note`, digest "Channels not collected".
- Unreadable files (locked, permissions) → `artifacts[].status: "error"`, `error` message, digest "Log files
  not included".
- Binary content → `status: "binary"` (or `presence` for catalog presence entries).
- Files older than the window are not discovered at all (they do not appear in the manifest).
- Catalog patterns with unset environment variables are skipped silently; scan roots that do not exist
  are reported in `notes`.

## 15. Compatibility

- Bundle format version is tied to the `tool.version` string (`0.2.0`). Future versions may add fields;
  consumers should ignore unknown keys and treat absent optional fields as empty/false.
- `events.jsonl` and `manifest.json` are the stable machine interfaces; markdown files are intended for
  humans and LLMs and may change wording between versions.
