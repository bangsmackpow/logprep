# logprep User Guide

This guide covers day-to-day use of `logprep`: the browser GUI, the CLI, recommended recipes, and
troubleshooting. For the exact bundle contents see [BUNDLE_FORMAT.md](BUNDLE_FORMAT.md); for feeding
bundles to AI assistants see [AI_AGENTS.md](AI_AGENTS.md).

## Contents

1. [Before you start](#1-before-you-start)
2. [The GUI, step by step](#2-the-gui-step-by-step)
3. [GUI field reference](#3-gui-field-reference)
4. [The CLI](#4-the-cli)
5. [Recipes](#5-recipes)
6. [Reading the console output](#6-reading-the-console-output)
7. [Running elevated (administrator)](#7-running-elevated-administrator)
8. [FAQ and troubleshooting](#8-faq-and-troubleshooting)
9. [Housekeeping and privacy](#9-housekeeping-and-privacy)

---

## 1. Before you start

- **OS:** Windows 10 / 11 or Windows Server (x64). Event Log access is through `wevtapi.dll`; host
  details come from the registry and process token.
- **Runtime:** none. `logprep.exe` is a single static executable. No installer, no PowerShell, no
  Python, no network access, no telemetry.
- **Privileges:** standard user works. Elevation is **optional** and only widens coverage (Security
  event log, protected operational channels, protected folders).
- **Time:** a typical 3-day collection takes roughly 5–60 seconds depending on how many log files are
  active and on disk speed; the ZIP step adds a few seconds for large bundles.
- **Where things go:** bundles are written to the folder you choose (`--out`, or the GUI "Save bundles
  under" field). Nothing is written anywhere else.

## 2. The GUI, step by step

### 2.1 Start the GUI

- **Double-click `logprep.exe`** (no arguments). A console window opens, the local web server starts on
  `127.0.0.1` on a random free port, and your default browser opens the page.
- Or run `logprep.exe gui` from a terminal. Options: `--addr 127.0.0.1:8080` to pick a port and
  `--no-open` to print the URL without launching the browser.
- **Keep the console window open** while you use the GUI. Closing it (or `Ctrl+C`) stops the server.
- The GUI is served only on the loopback interface. It embeds all HTML/CSS/JS; no CDN, no external
  requests, no telemetry.

### 2.2 Read the header badges and elevation banner

- The header shows `<host> · <OS description>` and a privilege badge: **Administrator (elevated)** or
  **Standard user**.
- As a standard user a yellow banner explains that the **Security** event log and some protected
  channels/folders will be skipped, and how to relaunch elevated (right-click `logprep.exe` → **Run as
  administrator**, which opens the GUI elevated, or run `logprep.exe gui` from an elevated terminal).
- You do not need to wait for elevation to get value: everything readable is collected, and every
  skipped channel/file is recorded in the bundle so the AI knows what it is missing.

### 2.3 Describe the problem (optional, recommended)

At the top of the form there is an **Issue** box with three optional text areas:

| Field | Injected into `prompt.md` as | What to write |
|---|---|---|
| **Problem / symptom** | `**Problem / question:**` | What is going wrong, the exact error text or behavior, which app/feature is affected. |
| **When it started / recent changes** | `**When it started / recent changes:**` | When it started, updates/installs/driver changes, whether it is reproducible, scope (one app or whole system). |
| **Extra instructions for the AI** | `**Additional instructions for the AI:**` | What you want from the answer: focus areas, constraints (e.g. "reversible steps only", "I can run PowerShell as admin"), output format. |

- All three are optional. Blank fields keep the default placeholder prompt, which you can edit in
  `prompt.md` after collecting.
- The text is redacted with the same rules as the logs (secrets scrubbed; PII if enabled) and is written
  into `prompt.md` **and** the paste packs. `manifest.json → prompt` records only which fields were
  present, not the text itself.
- Keep it concise and factual; 3–10 lines is usually ideal.

### 2.4 Choose collection settings

The main form has:

- **Look back:** number of days (default **3**) plus quick chips 1d / 3d / 7d / 14d / 30d. Events inside
  the window and log files *modified* inside the window are collected.
- **Sources:** `Windows Event Log` and `Log files` (both checked). Uncheck one to skip it — at least one
  must stay checked. `Auto-discover *.log under AppData / ProgramData` can be turned off to use only the
  curated catalog (faster, less noise).
- **Event levels:** `Critical`, `Error`, `Warning` checked; `Information` unchecked because it can be
  very large. At least one level must be selected when Event Log is on.
- **Scan extra folders:** optional, one folder per line. Each folder is scanned recursively for files
  modified inside the window with the scan extensions (`log, txt, out, wer, jsonl, ndjson, gz, zip`, and
  rotated names like `app.log.1`). Use this for line-of-business apps that logprep doesn't know about.

**Advanced options** (expand with a click):

- **Save bundles under:** parent folder (default `%USERPROFILE%\Documents\logprep`). Each run creates
  `lp-<HOST>-<YYMMDD>-<HHMMSS>\` plus `.zip` inside it. If the name already exists, `-2`, `-3`, … is
  appended. The folder is created if needed (`%ENV%` variables and `~` are expanded).
- **Also create a ZIP archive:** on by default. The ZIP contains a top-level folder and uses short paths
  so extraction works everywhere.
- **Custom time window override:** `since` and `until` text fields (local time). Accepts
  `YYYY-MM-DD HH:MM`, `YYYY-MM-DD HH:MM:SS`, `YYYY-MM-DD`, or RFC3339
  (`2026-12-18T08:00:00-06:00`). If either is set it replaces "Look back". A bare date for `until` means
  the end of that day. `since` must be before `until`; a `since` in the future is rejected.
- **Size limits:** per log file (default **4 MiB**, max 1024), total log text budget (default **200 MiB**,
  max 10240), events per channel (default **5000**). Files larger than the per-file limit contribute
  their **last** N MiB. Channels are capped to their most recent matching events. Every cap is flagged
  in the bundle.
- **Privacy:** `Scrub secrets` is on by default; `Also mask emails, MAC and IPv4 addresses` is off. See
  [SECURITY.md](../SECURITY.md).
- **Exclude channels:** comma-separated case-insensitive substrings of Event Log channel names to skip
  (e.g. `Kernel-Processor-Power, AppLocker`).

### 2.5 Collect

Click **Collect logs**. While the job runs:

- The button is disabled and a progress card shows the current stage plus a scrolling log:
  - *Collecting Windows Event Log events…* — channels are enumerated and queried (progress every 25).
  - *Discovering and reading log files…* — catalog/auto-discovery/scan folders, then parallel reads.
  - *Building digest…* — clusters, signals, highlights.
  - *Writing bundle files and ZIP…* — files, paste packs, manifest and archive.
- Polling keeps the page updated; refreshing the page while a job runs reconnects to it.
- Only one collection runs at a time (a second request gets HTTP 409).

### 2.6 Review the result

When the job finishes, the **Bundle ready** card appears:

- **Stats:** Events collected; Critical / Error / Warning split; Log files included; Presence-only
  (dumps / ETL); Paste packs.
- **Bundle:** full path to the bundle folder.
- **Open folder** — opens the bundle folder in Explorer.
- **Download ZIP** — downloads the archive produced for this run (hidden if the ZIP option was off).
- **Notes** (if any): per-channel caps, access-denied summary, discovery warnings.
- **Preview tabs** — `START_HERE.md`, `digest.md`, `prompt.md`, `timeline.md` (first 300,000
  characters), `manifest.json` (first 1,500,000 characters). Larger previews are marked as truncated;
  the files on disk are complete.
- The subtitle tells you whether your issue details were included in `prompt.md`.

If something fails, the form shows the error (for example an invalid time, an unwritable output folder,
or a collection error) and the button is re-enabled.

### 2.7 Send it to your AI

- **Upload:** attach the ZIP (or all files in the bundle folder) to your AI chat, and paste the contents
  of `prompt.md` as the message. Your problem is already in `prompt.md`.
- **Paste-only:** paste `prompt.md`, then `paste/paste-01.md`, `paste-02.md`, … in order.
- More detail, including what to say and what to expect back: [AI_AGENTS.md](AI_AGENTS.md).

## 3. GUI field reference

| GUI field | JSON key (`POST /api/collect`) | Default | Notes |
|---|---|---|---|
| Problem / symptom | `problem` | empty | Injected into `prompt.md`. |
| When it started / recent changes | `context` | empty | Injected into `prompt.md`. |
| Extra instructions for the AI | `instructions` | empty | Injected into `prompt.md`. |
| Look back | `days` | `3` | 1–3660 when no custom window is given; ignored when `since` is set. |
| Windows Event Log | `includeEvents` | `true` | Collect Event Log events. |
| Log files | `includeFiles` | `true` | Collect catalog/auto-discovery/scan files. |
| Auto-discover … | `discover` | `true` | Loose `*.log` discovery under AppData/ProgramData. |
| Critical / Error / Warning / Information | `levels` | `["critical","error","warning"]` | At least one when Event Log is on. |
| Scan extra folders | `scanRoots` | empty | One path per line (newlines, commas, semicolons also split). |
| Save bundles under | `outParent` | `%USERPROFILE%\Documents\logprep` | Parent folder for `lp-<HOST>-<YYMMDD>-<HHMMSS>`. |
| Also create a ZIP | `zip` | `true` | Writes `<bundle>.zip` next to the folder. |
| since / until | `since`, `until` | empty | Local time; overrides "Look back". |
| Per log file | `maxFileMB` | `4` | 1–1024 MiB; keeps the last N MiB of each file. |
| Total log text | `maxTotalMB` | `200` | 1–10240 MiB budget for decoded text across files. |
| Events per channel | `maxEventsPerChannel` | `5000` | Keeps the most recent matching events per channel. |
| Scrub secrets | `redactSecrets` | `true` | Secret-pattern redaction. |
| Mask emails, MAC and IPv4 | `redactPII` | `false` | PII redaction on top. |
| Exclude channels | `excludeChannels` | empty | Case-insensitive substrings, comma/semicolon separated. |

Fixed GUI defaults not exposed in the form: maximum total events 100,000; paste pack size 100,000 bytes;
maximum 20 paste packs; maximum 60 event clusters in the digest. Use the CLI if you need to change those.

## 4. The CLI

```
logprep                                   Launch the GUI (same as "logprep gui")
logprep gui [--addr 127.0.0.1:0] [--no-open]
logprep collect [flags]
logprep catalog [--json]
logprep version
logprep help
```

- `logprep.exe` with no arguments launches the GUI — convenient for a desktop shortcut or double-click.
- `logprep collect` is silent-free by default (progress and a summary on stdout); add `--quiet` to
  suppress progress.
- Exit codes: `0` success, `1` collection/write failure, `2` bad usage.
- Boolean flags accept `--zip=false`, `--events=false`, `--redact=false`, etc.

### 4.1 `collect` flags

| Flag | Default | Meaning |
|---|---|---|
| `--days N` | `3` | Look back N days (ignored when `--since` is set). |
| `--since TIME` | – | Window start: `YYYY-MM-DD HH:MM[:SS]`, `YYYY-MM-DD` (midnight local) or RFC3339. |
| `--until TIME` | now | Window end. Same formats; a bare date means 23:59:59.999 local of that day. |
| `--out DIR` | `.\lp-<host>-<YYMMDD>-<HHMMSS>` | Bundle folder (relative to current directory unless absolute). `-2`, `-3`… if it exists. |
| `--zip` | `true` | Also write `<out>.zip`. |
| `--events` | `true` | Collect Windows Event Log events. |
| `--files` | `true` | Collect log files (catalog + discovery + scans). |
| `--discover` | `true` | Auto-discover `*.log` under `%APPDATA%`, `%LOCALAPPDATA%`, `%ProgramData%`. |
| `--no-live` | `false` | Do not query live channels (use with `--evtx`). |
| `--levels LIST` | `critical,error,warning` | Comma list of `critical,error,warning,info,verbose` or `all`. Empty string or `all` = every level. |
| `--channels SPEC` | `auto` | `auto` = classic 5 + enabled Admin/Operational channels; `classic` = only the classic 5; or a comma list of names. |
| `--exclude-channels LIST` | – | Comma-separated case-insensitive substrings of channel names to skip. |
| `--max-events-per-channel N` | `5000` | Most recent matching events kept per channel (`0` = unlimited). |
| `--max-events N` | `100000` | Total event cap; keeps the most severe, then most recent events. |
| `--evtx PATHS` | – | Offline `.evtx` file(s) and/or folder(s), comma-separated. Added to live channels unless `--no-live`. |
| `--scan DIR` | – | Extra folder to scan recursively (repeatable: `--scan A --scan B`, or comma/semicolon separated). |
| `--scan-ext LIST` | `log,txt,out,wer,jsonl,ndjson,gz,zip` | Extensions picked up in `--scan` folders. |
| `--catalog FILE` | – | JSON catalog overlay (extra or overriding log patterns). |
| `--problem TEXT` | – | Problem/symptom description injected into `prompt.md`. |
| `--problem-file FILE` | – | Read the problem description from a UTF-8 text/markdown file. Cannot be combined with `--problem`. |
| `--context TEXT` | – | Optional: when it started / recent changes. |
| `--instructions TEXT` | – | Optional: extra instructions for the AI. |
| `--redact` | `true` | Scrub secret-like values. |
| `--redact-pii` | `false` | Also mask emails, MAC addresses, IPv4 addresses. |
| `--max-file-mb N` | `4` | Per log file: keep the last N MiB (accepts decimals). |
| `--max-total-mb N` | `200` | Total decoded log text budget (accepts decimals). |
| `--paste-bytes N` | `100000` | Maximum bytes per `paste/paste-NN.md` (minimum 1000). |
| `--max-paste-packs N` | `20` | Maximum number of paste pack files. |
| `--max-clusters N` | `60` | Maximum clusters listed in `digest.md`. |
| `--quiet` | `false` | Suppress progress output (summary still printed). |

`logprep catalog` prints the 50 built-in patterns; `logprep catalog --json` includes `name`, `code`,
`title`, `category`, `pattern`, `kind`, `note`, `priority`, and `loose`.

### 4.2 Catalog overlay

`--catalog overlay.json` adds or replaces entries. The format is documented in [CATALOG.md](CATALOG.md)
and there is a ready-to-copy file at [examples/catalog-overlay.sample.json](../examples/catalog-overlay.sample.json).

## 5. Recipes

### 5.1 "Something broke in the last few days — here is everything"

```powershell
.\logprep.exe collect --days 3 `
  --problem "Wi-Fi disconnects every 10-15 minutes since the Dec 17 update" `
  --context "Started after KB503xxxx installed; only on 5 GHz" `
  --instructions "Check WLAN-AutoConfig, driver resets and power management"
```

Creates `.\lp-<host>-<YYMMDD>-<HHMMSS>\` and `.zip`. Upload the zip, paste `prompt.md`.

### 5.2 Problem description from a file

```powershell
.\logprep.exe collect --problem-file .\issue.md --out .\case-1234
```

`issue.md` can be any UTF-8 markdown; it is embedded verbatim under **Problem / question**.

### 5.3 Focused window around an incident

```powershell
.\logprep.exe collect --since "2026-12-18 07:30" --until "2026-12-18 09:00" --out .\incident-dec18
```

Or a single day, errors and criticals only, classic channels only (fast, small):

```powershell
.\logprep.exe collect --since 2026-12-17 --until 2026-12-17 --channels classic --levels error,critical --out .\dec17-errors
```

### 5.4 Include your line-of-business application's logs

```powershell
.\logprep.exe collect --days 2 --scan "D:\Apps\MyService\logs" --scan "C:\ProgramData\VendorX\logs" `
  --problem "MyService fails to start: 'license server unreachable'"
```

Scanned files are added as source `scan-1`, `scan-2`, … with priority just below the Windows core logs.
`--scan` takes folders (not wildcards); for precise patterns or reusable definitions, use an overlay
(next recipe).

### 5.5 Teach logprep about an app with a catalog overlay

Create `my-service.json` (see [examples/catalog-overlay.sample.json](../examples/catalog-overlay.sample.json)):

```json
[
  {
    "name": "my-service",
    "code": "mysvc",
    "title": "My Service logs",
    "category": "app",
    "pattern": "%ProgramData%\\MyService\\logs\\**\\*.log",
    "note": "Main service log",
    "priority": 30
  }
]
```

Then pass it on each run:

```powershell
.\logprep.exe collect --days 3 --catalog .\my-service.json
```

The pattern is processed before loose discovery, gets folder `logs/mysvc/`, and appears in
`digest.md` highlights/digest and `manifest.json` with your `title` and `note`.

### 5.6 Investigate another PC using exported event logs

On the affected PC (elevated PowerShell):

```powershell
wevtutil epl System D:\case\System.evtx
wevtutil epl Application D:\case\Application.evtx
wevtutil epl Security D:\case\Security.evtx
# optionally operational channels, e.g.:
wevtutil epl Microsoft-Windows-WindowsUpdateClient/Operational D:\case\WU.evtx
```

Copy the folder over and run logprep on your machine:

```powershell
.\logprep.exe collect --no-live --evtx D:\case --files=false --days 7 --out .\other-pc
```

The level/time window still applies, channel names come from the events, and messages are rendered
through the local provider metadata. If the provider's resources are not available locally, the message
falls back to `name=value` pairs from the event data.

### 5.7 Find out why Windows Update or an upgrade keeps failing

```powershell
.\logprep.exe collect --days 14 --levels error,critical,warning `
  --problem "Windows Update fails with 0x800f0922; feature update rolls back" `
  --out .\wu-problem
```

The catalog already includes CBS, DISM, Panther, WindowsUpdate, MoSetup, ReportingEvents, SetupPlatform
logs, WER reports and Windows Update ETW trace *presence* (binary `.etl` files are listed, not copied).
For much more of `CBS.log` use `--max-file-mb 32`.

### 5.8 Blue screens / unexpected reboots

```powershell
.\logprep.exe collect --days 30 --problem "PC reboots randomly, usually under load" `
  --instructions "Check Kernel-Power 41, BugCheck, WHEA, disk/NTFS and driver events" `
  --max-file-mb 8 --out .\bsod
```

Crash dumps (`C:\Windows\Minidump\*.dmp`, `MEMORY.DMP`, `LiveKernelReports`, `CrashDumps`) are recorded
as presence-only artifacts with size and timestamp, so the AI can see that a dump exists and when it was
written, without shipping binary files.

### 5.9 More logs / bigger worksets

```powershell
# keep the last 32 MiB of each file and allow 1 GiB total text
.\logprep.exe collect --days 3 --max-file-mb 32 --max-total-mb 1024 --out .\big

# raise per-channel event cap and total events
.\logprep.exe collect --days 7 --max-events-per-channel 20000 --max-events 400000

# larger / more paste packs for a long-context model
.\logprep.exe collect --days 3 --max-paste-packs 40 --paste-bytes 60000
```

### 5.10 Privacy-tight collection

```powershell
.\logprep.exe collect --days 1 --redact-pii --max-file-mb 2 --out .\shareable
```

Secrets are scrubbed by default; `--redact-pii` additionally masks emails, MAC and IPv4 addresses. To
disable all scrubbing (for a local-only analysis), pass `--redact=false`. See [SECURITY.md](../SECURITY.md).

### 5.11 Scheduled / repeatable captures

`logprep.exe` is a normal console program; schedule it with Task Scheduler, for example daily at 07:00
(adjust paths):

```powershell
New-Item -ItemType Directory -Force -Path C:\LogPrep\runs | Out-Null
$action = New-ScheduledTaskAction -Execute 'C:\Tools\logprep.exe' `
  -Argument 'collect --days 1 --quiet --out C:\LogPrep\runs'
$trigger = New-ScheduledTaskTrigger -Daily -At 7am
# Remove -RunLevel Highest if you do not want the task to run elevated (Security log will be skipped).
Register-ScheduledTask -TaskName 'logprep daily' -Action $action -Trigger $trigger -RunLevel Highest
```

(Each run creates a new timestamped `lp-<host>-…` bundle under `C:\LogPrep\runs`. As with interactive
runs, `RunLevel Highest` is what unlocks the Security channel.)

## 6. Reading the console output

```text
[events] Event Log: 449/449 channels/files queried
[events] Event Log: 16110 events collected from 36 channel(s) with matches
[files] Discovered 516 candidate log file(s); reading and decoding...
[files] Read 480/483 log files...
[digest] Building digest...
[bundle] Writing bundle files...
[done] Done: 16110 events, 354 log files, 38 presence-only artifacts in C:\cases\lp-PC1-261218-114411

Bundle : C:\cases\lp-PC1-261218-114411
Zip    : C:\cases\lp-PC1-261218-114411.zip
Events : 16110 (critical 0, error 3758, warning 12352, other 0) from 36 channels with matches
Files  : 354 text artifacts, 38 presence-only, 13 truncated · 20 paste pack(s)
Elapsed: 20.754s
Notes:
  - Event Log channel "Microsoft-Windows-Hyper-V-VmSwitch-Operational": capped at 5000 most recent matching events
  - Not running elevated: 46 Event Log channel(s) were skipped for access denied (see "Channels not collected"). Re-run as administrator for full coverage.

Next: prompt.md already includes your issue details — give your AI the bundle
      (upload the zip/folder, or paste prompt.md + paste/paste-01.md, paste-02.md, ... in order).
```

- **Events** counts only events inside the window/levels that were actually collected (after caps).
- **Files** counts text artifacts written under `logs/`, presence-only entries (dumps/ETL), and how many
  text artifacts were truncated to the per-file tail limit.
- **Notes** repeat what is also in `manifest.json → notes`, `digest.md` and `START_HERE.md`.
- The last block reminds you whether `prompt.md` already has your issue or still needs the placeholder
  replaced.

## 7. Running elevated (administrator)

Elevation changes coverage, not behavior:

- **Without elevation:** the Security channel is `skipped` (access denied), as are typically ~40
  operational channels (firewall, SMB, crypto, Hyper-V, diagnostics, …) and some protected files. These
  appear as `skipped` in `manifest.json → event_log.channels` and in `digest.md` under *Channels not
  collected*. `START_HERE.md` and `digest.md` both remind the AI that coverage was reduced.
- **With elevation:** those channels are queried normally; the bundle reports `elevated: true` and the
  privilege caveat text changes accordingly.

Ways to elevate:

- **GUI:** close the current instance, right-click `logprep.exe` → **Run as administrator**. With no
  arguments that launches the GUI elevated.
- **Terminal:** open PowerShell/Terminal with **Run as administrator** and run `logprep.exe gui` or
  `logprep.exe collect ...`.
- The GUI cannot self-elevate (no UAC prompt button); it detects the current token and tells you when
  you are not elevated.

## 8. FAQ and troubleshooting

**The browser did not open.** Look at the console; it prints `Open: http://127.0.0.1:<port>/`. Open
that URL manually. Ports are chosen randomly unless you passed `--addr`. If the browser opened but the
page is blank, wait a second and refresh; check that the console is still running.

**The GUI says "a collection is already running".** Only one job runs at a time. Wait for the progress
card to finish, or close and restart the GUI.

**"Could not reach the local logprep server."** The console window was closed or `Ctrl+C` was pressed.
Restart the GUI; the fields you typed are lost with the page.

**"No ZIP archive available" when clicking Download ZIP.** The run had the ZIP option off. Use the
bundle folder (`Open folder`) instead, or run again with the ZIP box checked.

**Why is the Security log missing?** You are not elevated. Re-run as administrator (section 7). The
bundle explicitly lists `Security` as `skipped — access denied — needs administrator`.

**I expected more events / channel X is empty.** Check the level filters (default excludes
Information/Verbose), the window (event timestamps must fall inside `--since`/`--until`), and channel
caps. `manifest.json → event_log.channels` lists every queried channel with its status, event count,
`truncated` flag, and note. Channels capped keep the **most recent** matching events.

**An old log file I know exists is not in `logs/`.** Log files are included only if their modification
time is inside the window; set `--days`/`--since` wider. If the file is in an unusual location, add
`--scan <folder>` or a catalog overlay entry. Zero-byte files are recorded as `empty`, locked files as
`error` with the OS message.

**A binary-looking file is listed as `binary`, or a `.dmp`/`.etl` is not copied.** By design: binary
files are detected and recorded as metadata (`status: binary`, `skipped`, or `presence`) instead of
garbling the bundle. Dump/ETL files are always presence-only.

**What is this weird file name like `logs/localapp/EXCEL-Primary1797…-40.log`?** Names under `logs/` are
shortened for Windows path limits. `manifest.json → artifacts[]` maps `id` → `original_path` (and
`source`, `title`, `sha256`). See [BUNDLE_FORMAT.md](BUNDLE_FORMAT.md#naming-rules).

**ZIP extraction still reports a long path.** Current bundles keep every entry to roughly 100 characters
including the top folder. If you still hit a limit, extract into a shorter folder (e.g. `C:\cases\`) or
use the bundle folder directly. Old bundles created before v0.2.0 used long paths and names — recreate
them with the current version.

**`prompt.md` does not contain my problem text.** Issue fields are only injected when provided: GUI
fields at the top of the form, or `--problem` / `--problem-file` / `--context` / `--instructions`. If you
typed something into the GUI but ran the collect before filling the box, edit `prompt.md` (or re-run).
Also check `manifest.json → prompt` flags.

**Paste packs do not include all my log files.** Paste packs are capped (`--paste-bytes` ×
`--max-paste-packs`, defaults 100,000 × 20). Large collections consume the packs on prompt + digest +
timeline. `START_HERE.md` states how many files are covered; upload the ZIP/folder for the complete set,
or raise both flags.

**The digest shows a file highlight with "No error-like keywords matched".** Highlights put files with
error-like lines first, then fill remaining slots in priority order. The keywords are a heuristic
(`error`, `fatal`, `critical`, `fail…`, `exception`, `panic`, `crash…`, `denied`, `timeout`,
`timed out`).

**Redaction replaced too much or too little.** Patterns are heuristics. `manifest.json → redaction`
shows counts per rule. Use `--redact=false` for a local-only bundle you will not share, or
`--redact-pii` for stricter masking. Review bundles before sharing them externally.

**A custom catalog entry does not match anything.** Check that environment variables in the pattern
exist (`%LOCALAPPDATA%`, custom ones), that the pattern uses `\\` in JSON, and that matching files were
modified inside the window. If nothing matches, no folder appears under `logs/` — there is no error for
a pattern with zero matches. Run `logprep catalog` to see built-ins, and test quickly with a narrow
window (e.g. `--since` today).

**Scan folders include unexpected files.** `--scan` picks up everything with `--scan-ext` extensions
(plus `*.log.*` rotations) modified in the window, subject to the built-in skip list (caches, browser
profile storage, `node_modules`, WinSxS, etc. — see [CATALOG.md](CATALOG.md)). Narrow the folder or the
extensions with `--scan-ext`; the per-file and total size budgets still apply.

**Timestamps look shifted.** `timeline.md` and `digest.md` show local time with a UTC offset;
`events.jsonl` carries `time` (UTC) and `time_local`; `manifest.json` has UTC RFC3339 for
`window.since`/`window.until` and the local `*_local` forms. `events.jsonl` timestamps are UTC.

**Where are the logs `logprep` itself reports?** `logprep` has no log file. Errors go to the console
(or the GUI error banner). Details about every file it attempted are in the bundle (`manifest.json`,
`digest.md`).

## 9. Housekeeping and privacy

- Each run creates a new `lp-<host>-<YYMMDD>-<HHMMSS>` folder + ZIP; nothing is overwritten. Delete old
  bundles manually or script cleanup (`Remove-Item C:\LogPrep\runs\lp-* -Recurse -Force`).
- Bundles contain log content from the machine. Treat them like sensitive diagnostics:
  - keep the default secret scrubbing on; consider `--redact-pii`;
  - remember that `manifest.json` contains original paths (which may include a username), host name,
    user name, and OS details; `original_path` is deliberately not scrubbed so follow-up commands and
    lookups work;
  - review the bundle before uploading it to a third-party AI service; use a local model for sensitive
    environments if needed;
  - delete bundles when you no longer need them.
- See [SECURITY.md](../SECURITY.md) for the full privacy model.
