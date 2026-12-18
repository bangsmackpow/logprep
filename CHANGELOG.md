# Changelog

All notable changes to `logprep` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions use
[Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-18

### Added

- **Issue details in the prompt.** The GUI has a new issue box at the top of the form with three
  optional fields — *Problem / symptom*, *When it started / recent changes*, and *Extra instructions
  for the AI* — that are injected into `prompt.md` (and the paste packs). Matching CLI flags:
  `--problem`, `--problem-file`, `--context`, `--instructions`. Issue text goes through the same
  secret/PII redaction as log content.
- `manifest.json → prompt` records which issue blocks were included (`problem_included`,
  `context_included`, `instructions_included`); the text itself is not duplicated in the manifest.
- `START_HERE.md` and the CLI summary adapt their next steps when issue details are already present.
- Catalog entries gained an optional short `code` (folder name under `logs/`, ≤10 characters), also
  supported in `--catalog` overlays.
- Documentation set: `docs/USER_GUIDE.md`, `docs/AI_AGENTS.md`, `docs/BUNDLE_FORMAT.md`,
  `docs/CATALOG.md`, `docs/DEVELOPMENT.md`, `SECURITY.md`, `CHANGELOG.md`, `examples/issue.sample.md`.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`): `gofmt` check, `go vet`, `go test`, build.

### Changed

- **Short paths for ZIP extraction.** Default bundle folders are now `lp-<host>-<YYMMDD>-<HHMMSS>`
  (for example `lp-PC1-261218-114411`) instead of `logprep-<host>-<full timestamp>`.
- **Short artifact names.** Files under `logs/` are stored as `logs/<code>/<flattened-name>` with a
  ≤44-character stem, generic parents dropped, and a 6-character hash suffix on name collisions.
  Bundle-relative artifact paths stay under ~75 characters; the original path remains in
  `manifest.json → artifacts[].original_path`.
- The GUI default output folder is now `%USERPROFILE%\Documents\logprep\lp-<host>-<YYMMDD>-<HHMMSS>`.
- Auto-discovery skips more non-log and bulky trees: browser storage directories (`indexeddb`,
  `leveldb`, `local storage`, `session storage`, `service worker`, `local extension settings`,
  `sync data`, `shared_proto_db`, `blob_storage`, `databases`, `*.leveldb`), whole Chrome/Edge/Brave/
  Firefox profile trees, and newly produced `lp-<host>-<YYMMDD>-<HHMMSS>` bundles (in addition to
  `logprep-*`).
- Binary-content detection now also applies to gzip and zip content (binary-looking files are recorded
  with metadata instead of being decoded as text).
- Log files are read and redacted concurrently (up to 8 workers); error-like line detection uses a
  fast case-insensitive keyword pre-filter.
- `logprep catalog` and `logprep catalog --json` now report `kind: "text"` for text entries instead of
  an empty value.
- Version bump to 0.2.0.

### Fixed

- Cluster signatures no longer expose the `0x` hex placeholder to the digit-normalization pass, so
  `0x…` values normalize consistently to `{hex}`.
- Duplicate "binary content" note removed from binary artifact records.
- Windows 11 is reported correctly in OS descriptions even when the registry `ProductName` still says
  "Windows 10".

## [0.1.0] - 2026-12-18

### Added

- Initial release: single static Windows executable (pure Go standard library) with a CLI and a local
  browser GUI.
- Windows Event Log collection through `wevtapi.dll`: classic channels plus enabled
  Administrative/Operational channels, XPath time + level filtering, provider message rendering,
  per-channel and total event caps, offline `.evtx` inputs, and explicit skipped/error reporting
  (including access-denied channels without elevation).
- Log file discovery: 50-entry curated catalog (crash dumps, WER, setup/servicing, Defender, SQL
  Server, IIS, Docker, Teams, Slack, VS Code, npm, temp/MSI logs, …), loose `*.log` auto-discovery
  under AppData/ProgramData, explicit `--scan` folders, and JSON `--catalog` overlays.
- Text decoding for UTF-16 LE/BE, UTF-8, CRLF, `.gz` and `.zip` with per-file tail limits and total
  text budget; binary detection; presence-only records for `.dmp`/`.etl`.
- Deterministic `digest.md` with notable crash/reboot/service/disk/NTFS/WHEA signals, event clusters,
  per-channel counts, log-file highlights, and coverage/gap notes.
- Bundle writer producing `START_HERE.md`, `prompt.md`, `digest.md`, `timeline.md`, `events.jsonl`,
  `manifest.json`, `logs/`, `paste/paste-NN.md`, and a ZIP archive.
- Secret redaction by default (passwords, tokens, API keys, private keys, JWTs, cloud keys) with
  optional PII redaction (emails, MAC, IPv4) and per-rule replacement counts in the manifest.
- GUI: embedded single-page local web UI on `127.0.0.1` with progress polling, result tabs, folder and
  ZIP download actions.
- Unit tests for bundle, collector parsing, digest, eventlog XML/query, logfiles, model, and redact.
