# Development Guide

Technical documentation for `logprep`: architecture, package responsibilities, Windows API usage,
algorithms, testing, and release steps. Version 0.2.0.

## Contents

1. [Technology and constraints](#1-technology-and-constraints)
2. [Repository layout](#2-repository-layout)
3. [Data flow](#3-data-flow)
4. [Package notes](#4-package-notes)
5. [Bundle assembly details](#5-bundle-assembly-details)
6. [Testing](#6-testing)
7. [Building and releasing](#7-building-and-releasing)
8. [Documentation map](#8-documentation-map)
9. [Conventions](#9-conventions)
10. [Roadmap ideas](#10-roadmap-ideas)

---

## 1. Technology and constraints

- **Language:** Go, pure standard library. `go.mod` declares `go 1.23` and has **no dependencies**;
  `CGO_ENABLED=0` builds work. Developed and tested with Go 1.27.5 on Windows 11 (amd64).
- **Platform:** Windows only. Event Log access and host information use `syscall` + `unsafe` calls into
  `wevtapi.dll`, `advapi32.dll`, and `kernel32.dll`; files carry `//go:build windows`.
- **Single binary:** the CLI and the GUI are one executable. The GUI is a local HTTP server plus one
  embedded HTML file (`//go:embed web/index.html`).
- **No network:** `logprep` never makes outbound network calls. The GUI listens on `127.0.0.1` only by
  default and opens the browser with `rundll32 url.dll,FileProtocolHandler <url>`.
- **No external tools:** no PowerShell, wevtutil, or reg.exe at runtime.

## 2. Repository layout

```text
main.go                       CLI entry point and subcommand flag parsing
go.mod                        module logprep (no requirements)
README.md                     Project overview and quick start
CHANGELOG.md                  Version history
SECURITY.md                   Privacy model and vulnerability reporting
docs/
  USER_GUIDE.md               GUI, CLI, recipes, FAQ
  AI_AGENTS.md                Handing bundles to AI assistants
  BUNDLE_FORMAT.md            Bundle specification
  CATALOG.md                  Built-in log locations and discovery rules
  DEVELOPMENT.md              This document
examples/
  catalog-overlay.sample.json Sample --catalog overlay
  issue.sample.md             Sample --problem-file
.github/workflows/ci.yml      Windows CI: gofmt, vet, test, build
internal/
  model/model.go              Event/Field types, level helpers, OneLine, TimelineLine
  sysinfo/sysinfo.go          Host, OS, elevation detection
  eventlog/wevtapi.go         wevtapi.dll bindings
  eventlog/xml.go             Event XML parsing and message fallback
  eventlog/collect.go         Channel selection, XPath query, worker pool, per-channel cap
  logfiles/catalog.go         Built-in catalog (50 entries), overlay loading, merging
  logfiles/glob.go            Env/glob expansion, ** walker, skip rules, slug/sanitize helpers
  logfiles/discover.go        Discovery, dedupe, priority sort, short artifact IDs
  logfiles/read.go            Tail reads, gzip, zip, decoding, binary detection, text analysis
  logfiles/artifact.go        Artifact manifest record
  redact/redact.go            Secret and PII rules with atomic counters
  digest/digest.go            Clustering, signal rules, digest.md rendering
  digest/util.go              Regexp helper
  bundle/bundle.go            Input/Manifest types, Write pipeline
  bundle/text.go              Prompt template/BuildPrompt, START_HERE.md
  bundle/paste.go             Paste pack builder
  bundle/zip.go               Folder zipping
  collector/collector.go      Orchestration, defaults, budgeting, parallel reads, naming helpers
  collector/parse.go          Time/level/list argument parsing
  gui/server.go               Local HTTP server, job manager, API handlers
  gui/web/index.html          Embedded single-page UI
```

Every `internal/*` package except `model`, `redact`, `paste`/`bundle` pieces has its own `_test.go`.

## 3. Data flow

```text
                 ┌────────────────────────────────────────────────────────────┐
                 │ main.go → collector.Run(opts, progress)                    │
                 └────────────────────────────────────────────────────────────┘
   sysinfo.Collect()            redact.New(secrets, pii)            window: since/until
          │                              │                                  │
          ▼                              ▼                                  ▼
 ┌───────────────────┐   events   ┌───────────────────────────────────────────────┐
 │ eventlog.Collect  │──────────▶ │ parallel channel queries (wevtapi.dll)        │
 │ channel selection │            │ XPath(time, levels) → XML → message → redact  │
 └───────────────────┘            └───────────────────────────────────────────────┘
          │                                                                       │
          │            ┌───────────────────────────────────────────────┐          │
          ├──────────▶ │ logfiles.Discover + readCandidates (workers)  │          │
          │            │ catalog + discovery + scans → decode → redact │          │
          │            └───────────────────────────────────────────────┘          │
          ▼                              ▼                                       ▼
   total event cap              artifacts (included/binary/presence/…)       notes
          │                              │                                       │
          └──────────────┬───────────────┴───────────────────────────────────────┘
                         ▼
              digest.Build(events, artifacts, channels, …)  → digest.md text
                         ▼
              bundle.Write(Input) → folder + ZIP
                 START_HERE.md, prompt.md, digest.md, timeline.md, events.jsonl,
                 manifest.json, logs/**, paste/**
```

`collector.Run` is the only orchestrator; it reports progress through a mutex-serialized callback
(`stage`, `message`) used by both the CLI printer and the GUI job log.

## 4. Package notes

### 4.1 `main.go`

- `os.Args[1]` selects `collect`, `gui`, `catalog`, `version`, `help`; **no arguments → GUI** (convenient
  for double-click / shortcut).
- `collect` uses `flag.NewFlagSet` with `ContinueOnError`. Unknown/invalid flags or extra arguments exit
  with code `2`. `--problem-file` is read after parsing and is mutually exclusive with `--problem`.
- Channel spec parsing: `auto` (empty list → auto-select in `eventlog`), `classic`
  (`eventlog.ClassicChannels`), or comma-separated names. `ChannelsLabel` is recorded in the manifest.
- Lists (scan roots, exclude channels, evtx inputs, extensions) are split on `,`/`;` (`multiFlag` also
  allows repeated `--scan`).
- `printResult` prints bundle paths, counts, elapsed time, notes, and a next-step hint that depends on
  `manifest.prompt`.

### 4.2 `internal/model`

- `Event` is the normalized record; `When time.Time` is runtime-only (`json:"-"`); `TimeUTC` and
  `TimeLocal` are preformatted strings.
- `LevelName(1..5)` → critical/error/warning/info/verbose; `LevelRank` orders severity (0 = critical).
- `OneLine(s, maxRunes)` collapses all whitespace to single spaces and clips with `…`.
- `TimelineLine()` renders `local-time-ms | LEVEL | channel | provider (event id) | message`
  (message via `OneLine(…, 1200)`).

### 4.3 `internal/sysinfo`

- Registry reads via `advapi32.RegGetValueW(HKLM, SOFTWARE\Microsoft\Windows NT\CurrentVersion, …)`:
  `ProductName`, `DisplayVersion`, `CurrentBuild`, `EditionID`, and DWORD `UBR`.
- `OSInfo.Description()` joins product, display version, `build <Build>.<UBR>`, arch. Because Windows 11
  still reports `ProductName = "Windows 10 …"`, builds ≥ 22000 rewrite the prefix to `Windows 11`.
- `IsElevated()`: `GetCurrentProcess` → `OpenProcessToken(TOKEN_QUERY)` →
  `GetTokenInformation(TokenElevation=20)`.
- `Collect()` returns hostname, `DOMAIN\user` from environment, elevation, OS info, and `time.Local`
  zone name.

### 4.4 `internal/eventlog`

**Bindings (`wevtapi.go`).** Lazy-loaded `wevtapi.dll` procedures: `EvtQuery`, `EvtNext`, `EvtClose`,
`EvtRender`, `EvtOpenPublisherMetadata`, `EvtFormatMessage`, `EvtOpenChannelEnum`,
`EvtNextChannelPath`, `EvtOpenChannelConfig`, `EvtGetChannelConfigProperty`.

- `evtQuery(path, query, flags)` with `EvtQueryChannelPath` or `EvtQueryFilePath` plus
  `EvtQueryReverseDirection` (newest first, so a cap keeps the most recent events).
- `evtRenderXML` uses the two-call `EvtRender(EvtRenderEventXml)` pattern (first call returns
  `ERROR_INSUFFICIENT_BUFFER` + required bytes).
- `evtFormatMessage` uses the two-call `EvtFormatMessage(EvtFormatMessageEvent)` pattern (counts in
  UTF-16 characters). Unresolved-insert errors (15029–15031) still return the partially formatted text.
- `publisherCache` caches `EvtOpenPublisherMetadata` handles per `provider + "\x00" + logFile`
  (0 = unavailable) so hot channels do not reopen metadata for every event. For live channels
  `logFile` is empty; for offline `.evtx` files it is the file path.
- `channelConfigUint32(channel, propID)` reads an `EVT_VARIANT` into a 32-byte buffer: scalar value in
  the first 4 bytes (`BOOLEAN`/`DWORD`), type at offset 8 on amd64. `EvtChannelConfigEnabled = 0`,
  `EvtChannelConfigType = 2` (`Admin=0`, `Operational=1`, `Analytic=2`, `Debug=3`).
- `enumerateChannels()` loops `EvtNextChannelPath` until `ERROR_NO_MORE_ITEMS (259)`, growing the buffer
  on `ERROR_INSUFFICIENT_BUFFER (122)`.

**Selection and collection (`collect.go`).**

- `SelectChannels()`: classic five (`System`, `Application`, `Security`, `Setup`, `ForwardedEvents`)
  if present, plus every other channel that is enabled, has type Admin or Operational, and does not end
  in `/Analytic` or `/Debug`.
- `BuildQuery(since, until, levels)`:
  `*[System[(Level=1 or …) and TimeCreated[@SystemTime>='…'] and TimeCreated[@SystemTime<='…']]]`.
  Lower bound is floored to the millisecond, upper bound ceiled to the next millisecond; events are then
  filtered against the exact `since`/`until` after parsing.
- `Collect(opts)` builds targets (live channels + offline `.evtx` files), runs a worker pool
  (`min(NumCPU, 8)`), and merges results in target order, sorting events by time, channel, record ID.
  Progress callbacks receive `(done, total)`.
- `collectOne` fetches batches of 64 handles via `EvtNext`, renders XML, parses, formats the message,
  closes the handle, redacts, and stops when the per-channel cap is hit (closing leftover handles and
  setting `truncated`).
- Error classification: `ERROR_ACCESS_DENIED (5)` → `skipped` with note
  `access denied — needs administrator`; `ERROR_EVT_CHANNEL_NOT_FOUND (15007)` / `15005` → `skipped`;
  anything else → `error` with the OS message. Render/parse failures are counted in the channel note.
- `ExpandEvtxInputs` accepts files or directories (`.evtx` inside), de-duplicating by cleaned lowercase
  path; missing inputs become notes.
- A channel's `status` is `ok` when events > 0, `empty` when queried without matches, unless already
  `skipped`/`error`.

**XML parsing (`xml.go`).** `parseEventXML` unmarshals the `Event` element (System/Provider/EventID/
Level/TimeCreated/EventRecordID/Channel/Computer/Security, EventData/Data, UserData). Timestamps parse
as RFC3339Nano (UTC). `fallbackMessage` builds `name=value; …` from EventData (or unnamed values joined
by `; `, or text extracted from UserData) when the provider's message resource is unavailable.
`normalizeMessage` normalizes CRLF/CR to LF, trims, and strips trailing NULs.

### 4.5 `internal/logfiles`

**Catalog (`catalog.go`).** `CatalogEntry{Name, Code, Title, Category, Pattern, Kind, Note, Priority,
Loose}`. `BuiltinCatalog` has 50 entries (see [CATALOG.md](CATALOG.md)). `LoadCatalogFile` accepts a
JSON array or `{"entries": [...]}`, slugifies `Name`/`Code`, validates `Kind` (`text`/`presence`),
defaults `Category=custom`, `Title=Name`, `Priority=150`. `MergeCatalog` replaces same-name built-ins
and stable-sorts by priority.

**Patterns (`glob.go`).**

- `expandEnvPattern` expands `%VAR%` via `os.LookupEnv`; an unset variable returns `errMissingEnv`
  (pattern skipped silently).
- Patterns are split into volume root + segments. Segment matching:
  - literal → `os.Stat`/`os.ReadDir` join;
  - wildcard (`*`, `?`) → regexp `(?i)` per segment (compiled regexps cached in a `sync.Map`);
  - `**` → `filepath.WalkDir` from the current directory; for every visited directory, `skipDirPath`
    is checked and the remaining segments are matched recursively. Results are de-duplicated by
    lowercased cleaned path.
- `skipDirPath(path, name)` excludes directory names in `skipDirNames`, names ending in `.leveldb`,
  directories starting with `logprep-`, those matching `^lp-[a-z0-9._-]+-\d{6}-\d{6}(-\d+)?$`,
  browser profile trees by path suffix, and reparse points/symlinks (`isReparse` checks
  `os.ModeSymlink` and `FILE_ATTRIBUTE_REPARSE_POINT` via `Win32FileAttributeData`). See
  [CATALOG.md §3](CATALOG.md#3-global-exclusions) for the full list.
- `patternRoot` returns the static directory prefix (before the first wildcard segment; for literal
  patterns `filepath.Dir`). It is used to compute the relative path of each match.
- Helpers: `normalizeSlug` (lowercase alphanumeric + single dashes), `sanitizeSegment` (invalid
  filename characters → `_`, trims dots/spaces, empty/`.`/`..` → `_`).

**Discovery (`discover.go`).**

1. Iterate sorted catalog entries. For each readable pattern, expand matches; keep regular files with
   `since ≤ mtime ≤ until`; compute `rel` from `patternRoot`; add to the candidate map. A duplicate path
   is replaced only by an entry with a lower priority number.
2. Walk each scan root with `--scan-ext` extensions (or names containing `.log.`), applying the same
   filters and skip rules; entry name `scan-<n>`, category `scan`, priority 85. Missing roots are noted.
3. Sort candidates by priority, then modification time descending, then path.
4. Assign artifact IDs with `entryCode` + `bundleArtifactID` (see
   [BUNDLE_FORMAT.md §3](BUNDLE_FORMAT.md#3-naming-rules)):
   - `entryCode`: slug of `Code` or `Name`, clipped to 10 characters, trimmed; fallback `logs`.
   - `bundleArtifactID`: sanitize relative segments, split extension (kept only if 2–8 chars), prefix
     meaningful parent folder (skip `log`, `logs`, `diagnostics`, `temp`, `tmp`), trim and clip stem to
     44 runes (`clipRunes`, no ellipsis), append extension. On collision insert
     `-<sha256(lower(cleaned originalPath))[:6]>` with the stem clipped to 37, then `-2`, `-3`… if still
     colliding.

**Reading (`read.go`).** `ReadArtifact(path, maxBytes, redact)` dispatches on `.gz`/`.zip` extension:

- Plain: if `size > maxBytes`, `Seek(size-maxBytes)` and drop the partial first line
  (`dropPartialFirstLine`); else read all. Empty/whitespace → `Empty`. `looksBinary` →
  `Binary`. Otherwise `decodeText`.
- Gzip: `gzip.NewReader` → `io.Copy` into `tailBuffer{max: maxBytes}` (keeps the last `maxBytes` bytes
  while counting the total uncompressed size). Tail + note `gzip-compressed; N uncompressed bytes`.
- Zip: `zip.OpenReader`; iterate entries in archive order; text-like extensions
  (`log txt out json jsonl ndjson xml csv wer lo_`) are read up to the remaining budget, binary-looking
  entries skipped, then decoded and appended under `----- zip entry: <name> -----` headers. Entries
  skipped for being non-text/binary/over-budget are counted in the note. `encoding = zip`.
  (Note: any entry with a non-text extension counts as one skipped entry, as does each binary or
  over-budget text entry.)
- `decodeText`: UTF-8 BOM → strip; UTF-16 LE/BE BOM → decode; else `guessUTF16` (sample ≤4096 bytes;
  more than 1/3 of one parity-zero positions and the other parity ≤1/10 → UTF-16 LE/BE); else UTF-8
  with `strings.ToValidUTF8(…, "\uFFFD")` and NUL removal. Newlines normalized.
- `looksBinary`: BOM / UTF-16 pattern → text; otherwise >3% control bytes in the first 8 KiB → binary.
- `AnalyzeText(text, maxHits)`: counts lines and error-like lines (keyword pre-filter: `error`, `fatal`,
  `critical`, `fail`, `exception`, `panic`, `crash`, `denied`, `timeout`, `timed out`, `timed-out`,
  case-insensitive via lowercased `strings.Contains`), and collects the last `maxHits` matching lines,
  each trimmed and clipped to 240 runes.
- Redaction runs on the final decoded text (`redact(text)`) before returning.

### 4.6 `internal/redact`

- `New(secrets, pii bool)`; `(*Redactor).Text(s)` is nil-safe and concurrency-safe (atomic counters per
  rule index). Rules are precompiled regexps; tables are in [BUNDLE_FORMAT.md §13](BUNDLE_FORMAT.md#13-redaction).
- `Counts()` returns non-zero counts keyed by rule name; `Total()` sums them.
- Rules run in fixed order: secrets first, then PII. Replacement uses `ReplaceAllStringFunc` wrapping
  `ReplaceAllString` so each match can be counted.

### 4.7 `internal/digest`

- `BuildClusters(events)`: key `lower(provider)|eventID|NormalizeMessage(message)`. Per cluster:
  count, first/last time (UTC comparison), set of channels (sorted), level = most severe seen, example
  = event that set first/level (for sorted input: the earliest event at the most severe level). Sort:
  severity rank asc, count desc, last desc, provider asc, event ID asc.
- `NormalizeMessage`: lowercase, trim; GUID regex → `{guid}`; `0x[0-9a-f]+` → `{hex}`; `\d+` → `#`
  (order matters: `{hex}` avoids digits so the number pass does not touch it); collapse whitespace;
  clip to 220 runes.
- `SignalLabel(event)` implements the rule table in
  [BUNDLE_FORMAT.md §6.2](BUNDLE_FORMAT.md#62-notable-signals) using the lowercased provider name.
- `Build(Input)`: renders sections in order (collection summary, notable signals, clusters, counts by
  channel, channels not collected, log highlights, presence artifacts, not-included files, notes).
  Limits: `MaxSignals` 200, `MaxClusters` from options (default 60), `MaxFileHighlights` 40, problem
  artifacts listed up to 40, example message `OneLine(…, 600)`, signal message `OneLine(…, 300)`.

### 4.8 `internal/bundle`

- Types: `Input`, `Manifest` (with nested `ToolInfo`, `CollectOptions`, `WindowInfo`, `EventLogSummary`,
  `PastePack`, `Totals`, `RedactionSummary`, `PromptInfo`), `Result`. Field names and JSON tags are the
  authoritative schema in [BUNDLE_FORMAT.md §9](BUNDLE_FORMAT.md#9-manifestjson).
- `BuildPrompt(problem, context, instructions)`: returns `PromptText` when all are empty; otherwise
  concatenates `promptHeader` + problem block (or default placeholder) + optional context/instructions
  blocks + `promptBody`. `issueParts(in)` lists present inputs for `START_HERE.md`.
- `Write(in)` order:
  1. `MkdirAll(outDir)`; write each included artifact's `logs/...` file, prefixing the truncation
     marker when `Truncated`.
  2. `timeline.md` (`TimelineText(in)`), `events.jsonl` (one `json.Marshal(event)` per line),
     `prompt.md` (`BuildPrompt`), `digest.md`.
  3. Paste packs: sections `prompt.md`, `digest.md`, `timeline.md`, then each included artifact
     (`log file: <original_path>  [<id>]`). `BuildPastePacks` packs sections line-by-line into chunks of
     `PasteBytes` (long lines hard-split), caps at `MaxPastePacks`, and reports which sections were
     fully covered. Each pack file gets a header comment
     `<!-- logprep paste pack N of M | host HOST | since → until -->`. Covered-file counts and
     `PasteTruncated = packCapTruncated && coveredFiles < totalFiles` go into `Totals`.
  4. `manifest.json` (2-space indented, trailing newline). It is built after paste packs and before
     `START_HERE.md`, then `START_HERE.md` is written using the final manifest numbers.
  5. ZIP via `ZipDir(outDir, outDir+".zip")`: top-level folder = base name of `outDir`, Deflate,
     stored file mode/timestamps from disk, forward-slash entry names. On zip failure the folder
     remains and the error names the folder.
- Totals and counts are computed from the final artifact list and events, independent of what the
  caller passed in (e.g. `totals.events = len(events)`).

### 4.9 `internal/collector`

- `Options` holds every collection knob (CLI/GUI flags plus `Problem`, `Context`, `Instructions`).
  `ApplyDefaults` fills zero values: days 3 (unless `Since` set), per-channel 5000, total events
  100000, per-file 4 MiB, total text 200 MiB, clusters 60, paste bytes 100000, paste packs 20,
  `ChannelsLabel` `auto`.
- `Run(opts, progress)`:
  1. Serialize progress callbacks with a mutex; wrap the user callback.
  2. Window: `until = opts.Until` or `time.Now()`; `since = opts.Since` or
     `until − days×24h`. Reject `since ≥ until`. `daysLabel` is `opts.Days` or the rounded window length.
  3. `sysinfo.Collect()`, `redact.New(...)`.
  4. **Events:** call `eventlog.Collect` with mapped options; gather `Channels`, `Notes`. If
     `len(events) > MaxEvents`, stable-sort by (severity rank asc, time desc, record ID desc), truncate,
     re-sort chronologically, and record `EventsDropped` + a note. Build channel notes (caps, access
     denied count for non-elevated runs).
  5. **Files:** load overlay (`LoadCatalogFile`) and `MergeCatalog`; drop `Loose` entries when
     `!opts.Discover`; `logfiles.Discover`; `readCandidates`.
  6. **Digest:** build `digest.Input` (channel summaries, redaction summary text, notes) and render.
  7. **Bundle:** default `outDir` = `DefaultBundleName(host, started)`; `uniqueDir` appends `-2`, `-3`…
     when the path exists; redact issue text with `red.Text(strings.TrimSpace(...))`; pass everything to
     `bundle.Write`; return a `Result`.
- `readCandidates`: plan per-file budgets in priority order (`limit = min(maxPerFile, budgetLeft)`;
  `budgetLeft −= min(candidate.Size, limit)` so gzip/zip growth is bounded later at assembly); read
  concurrently with `min(NumCPU, 8)` workers; assemble artifacts in candidate order, enforcing the total
  budget (`status: skipped` once `includedTotal ≥ maxTotal`), classifying `empty`/`binary`/`error`,
  computing SHA-256 (`bundle.SHA256Hex`), `AnalyzeText(text, 6)`, and progress every 20 reads.
- Helpers: `ShortHost` (≤16 chars of `[A-Za-z0-9._-]`, trimmed, fallback `win`),
  `DefaultBundleName` (`lp-<host>-<YYMMDD>-<HHMMSS>` using local time), `humanBytes`, `joinNotes`.
- Argument parsing in `parse.go`: `ParseTimeArg` (RFC3339Nano, `YYYY-MM-DD[ T]HH:MM[:SS]`, or date-only
  with `dateOnly=true`; date-only values are local midnight — callers extend `until` by `24h − 1ms`),
  `ParseLevels` / `ParseLevelsList` (`all`/empty → nil, which means no level filter), `SplitList`.

### 4.10 `internal/gui`

- `Run(Options{Addr, NoOpen})`: `sysinfo.Collect`; default output parent `%USERPROFILE%\Documents\logprep`
  (fallback `logprep-bundles` without a home dir); `net.Listen("tcp", Addr)` (default `127.0.0.1:0`);
  prints URL/host/privilege; opens the browser unless `NoOpen`; serves until stopped.
- Routes:
  - `GET /` → embedded `index.html` (only exact path `/`; others 404).
  - `GET /api/defaults` → host, user, elevated, OS description, timezone, defaultDays 3, outParent,
    version, catalog count.
  - `POST /api/collect` → requires `Content-Type: application/json`, body ≤ 1 MiB; decodes
    `collectRequest`; `buildOptions` validates and maps to `collector.Options`; rejects with 409 if a
    job is running; otherwise starts a goroutine and returns the job view.
  - `GET /api/status` → latest `jobView` (`idle` / `running` / `done` / `error`, stage, log lines,
    timestamps, `result` with counts, duration, `prompt_included`, notes).
  - `GET /api/preview?name=…` → only `START_HERE.md`, `digest.md`, `prompt.md`, `timeline.md`
    (300,000-char preview cap) and `manifest.json` (1,500,000-char cap) from the latest completed
    bundle; `{name, text, truncated}`.
  - `POST /api/open` → starts `explorer.exe <bundle dir>`.
  - `GET /api/download` → serves the job's ZIP with `Content-Disposition: attachment`.
- `buildOptions` validation/defaults: at least one source; `includeEvents` requires ≥1 level; `since`
  must be before `until`; `since` in the future (without `until`) rejected; `maxTotalMB` ≤ 10240;
  `maxFileMB` ≤ 1024 (default 4); `maxTotalMB` default 200; `maxEventsPerChannel` default 5000;
  `maxClusters` default 60, ≤ 500; `maxEvents` 100000; paste 100000 × 20 fixed; `outDir` =
  `parentAbs / collector.DefaultBundleName(host, now)`; parent is created with `MkdirAll`.
- Security posture: loopback bind by default, JSON content-type required for POST, fixed preview
  allowlist (no path traversal), bundle path taken only from the server-side job result, no secrets or
  tokens in the UI, no external resources.
- The job stores log lines under its own mutex; `addLog` caps at 400 lines. Status polling only reads
  snapshots.

### 4.11 `internal/gui/web/index.html`

Single static page, vanilla JS/CSS, no dependencies. Reads `/api/defaults` to show badges/elevation
banner, collects form fields into JSON, posts to `/api/collect`, polls `/api/status` every 600 ms while
running, renders stats/notes/tabs, loads previews via `/api/preview`, opens the folder via `/api/open`,
and downloads the ZIP via `/api/download`. All dynamic text is inserted with `textContent`.

## 5. Bundle assembly details

- **Ordering guarantees:** events are chronological (ties: channel, record ID); artifacts are in
  priority order (ties: mtime desc, path); clusters are severity/count ordered; highlights are
  error-bearing files first.
- **Determinism:** same inputs and files produce the same content except timestamps, host state, and
  `paste` numbering; artifact IDs depend on discovery order and original paths via the collision hash.
- **IDs and paths:** use forward slashes in the manifest (`logs/...`, `paste/...`); convert with
  `filepath.FromSlash` when writing to disk.
- **Truncation:** three independent places — event channel cap, per-file tail, total text budget —
  each recorded in manifest fields, digest, and `START_HERE.md`.

## 6. Testing

```powershell
go test ./... -count=1
go vet ./...
gofmt -l .
```

Unit tests (no network, no elevation, pure Go):

| Package | File | Coverage |
|---|---|---|
| `model` | `model_test.go` | `OneLine` collapsing/clipping, `TimelineLine` format, level mapping/ordering. |
| `redact` | `redact_test.go` | Each secret rule, false-positive cases, PII rules, counts, nil/disabled redactor. |
| `collector` | `parse_test.go` | `ParseTimeArg` variants/errors, `ParseLevels`, `SplitList`, `DefaultBundleName`/`ShortHost`. |
| `eventlog` | `xml_test.go` | Event XML parsing (System/EventData), UserData fallback, invalid XML, message normalization, `BuildQuery` bounds/levels. |
| `logfiles` | `logfiles_test.go` | UTF-16/UTF-8 decoding and heuristics, binary detection, env expansion, `patternRoot`, `globExpand` (case-insensitive, `**`, exclusions, old bundles), `Discover` (window, dedupe, scan roots, IDs), short ID algorithm/collisions, plain/gzip/zip reads, tail truncation, `AnalyzeText`, slug/sanitize. |
| `digest` | `digest_test.go` | Message normalization, cluster grouping/sorting/example selection, signal labels, full digest rendering (highlights order, tables, gaps), empty input. |
| `bundle` | `bundle_test.go` | Paste pack splitting/caps/long lines, `BuildPrompt` default/injected blocks, full `Write` (all files, manifest schema, zip entries, truncation marker, no content leakage into manifest), no-zip + pack-cap cases, prompt flags, SHA-256. |

Live smoke checks (run manually on a Windows machine; not automated because they read the live Event
Log and real files):

1. `logprep.exe collect --days 1 --files=false --zip=false --out .\smoke-events` — non-elevated run
   should list `Security` as skipped and produce events + timeline + digest.
2. `logprep.exe collect --days 1 --out .\smoke-full` — inspect `manifest.json` totals and
   `digest.md`; check the longest path under `logs/` is short (≤ ~75 chars relative).
3. Extract the ZIP into a deep folder and confirm extraction succeeds.
4. `logprep.exe gui --no-open --addr 127.0.0.1:8765` then exercise `/api/defaults`, `/api/collect`
   with issue text, `/api/status`, `/api/preview?name=prompt.md`, `/api/download`.
5. Run an elevated collection once to confirm the Security channel is collected (status `ok`).

CI (`.github/workflows/ci.yml`) runs `gofmt -l` (fails if non-empty), `go vet ./...`,
`go test ./... -count=1`, and `go build -o logprep.exe .` on `windows-latest` with the Go version from
`go.mod`.

## 7. Building and releasing

```powershell
gofmt -w .
go vet ./...
go test ./... -count=1
go build -o logprep.exe .
```

- Cross-compiling from another OS is possible (pure Go):
  `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o logprep.exe .`
- The binary is deliberately excluded from git (`.gitignore`: `/logprep.exe`, `*.exe`). Build locally
  or attach `logprep.exe` to a GitHub release.
- **Version string** lives in `internal/bundle/bundle.go` (`ToolVersion`), used by `logprep version`,
  `manifest.json → tool.version`, and the GUI footer/API.
- Release checklist:
  1. update `ToolVersion`, `README.md` version line, and `docs/BUNDLE_FORMAT.md` header/example;
  2. add a `CHANGELOG.md` entry;
  3. `gofmt`, `vet`, `test`, build, run the live smoke checks;
  4. commit, tag `vX.Y.Z`, push with tags; attach the built exe/zip to the GitHub release.

## 8. Documentation map

| Document | Audience | Keep in sync with |
|---|---|---|
| [README.md](../README.md) | New users | CLI flags, feature list, version |
| [docs/USER_GUIDE.md](USER_GUIDE.md) | Users | GUI fields, CLI flags, defaults, recipes |
| [docs/AI_AGENTS.md](AI_AGENTS.md) | Users + prompt authors | `prompt.md` text, paste pack behavior, gaps |
| [docs/BUNDLE_FORMAT.md](BUNDLE_FORMAT.md) | Agent/tool authors | Manifest JSON tags, digest rules, redaction rules, naming |
| [docs/CATALOG.md](CATALOG.md) | Users adding log sources | `BuiltinCatalog`, skip lists, overlay format |
| [docs/DEVELOPMENT.md](DEVELOPMENT.md) | Contributors | Package layout, algorithms, tests |
| [SECURITY.md](../SECURITY.md) | Everyone | Redaction scope and privacy model |

When changing behavior, update the matching document and any unit test that pins the format.

## 9. Conventions

- **Standard library only.** Avoid adding module dependencies; if one becomes unavoidable, discuss the
  trade-off first and update docs/CI.
- **No panics for user input or environment problems.** Collection errors for a channel/file are
  recorded; only unrecoverable setup failures (cannot create output folder, cannot write manifest)
  return an error.
- **Errors carry context** (`fmt.Errorf("…: %w", err)`).
- **Windows files** start with `//go:build windows`. Plain logic (model, redact, paste packing) stays
  platform-neutral for easy testing.
- **Shared state** is guarded by mutexes or atomics (redaction counters, publisher cache, job state,
  progress callback); readers receive snapshots.
- **Output formats are contracts.** Changing JSON tags, markdown section headings, ID naming, or
  prompt text requires documentation and test updates.
- **No telemetry, no network, no background services.**

## 10. Roadmap ideas

Not implemented; candidates for future versions:

- Native MCP server (`logprep mcp`) exposing events/artifacts/digest as queryable tools for agents.
- `logprep ask "symptom"` that posts a bundle to a configured provider API (kept out of the collector
  today on purpose).
- ETW `.etl` decoding and crash-dump summary extraction (e.g. via `dbghelp`/minidump streams).
- Service/driver/startup inventory snapshot alongside logs (installed updates, hotfixes, boot time).
- Config profiles / persisted GUI settings and saved scan folders, named catalog overlays.
- Incremental "what changed since yesterday" comparisons between two bundles.
- Localized Event Log message handling for offline `.evtx` from other locales.
- Optional self-contained single-file export (one markdown per bundle) for strict chat limits.
