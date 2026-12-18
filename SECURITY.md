# Security and Privacy

`logprep` collects diagnostic data from a Windows machine and packages it for analysis, often by an AI
assistant. This document explains what it does with your data, how far redaction goes, and how to
report a security issue.

## Supported versions

Security fixes are applied to the latest released version (currently **0.2.0**).

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting on the repository (**Security → Report a vulnerability**) with:

- the affected version and OS,
- a description of the issue and its impact,
- steps to reproduce (a minimal input or bundle if applicable).

You can expect an acknowledgement within a few days. Please allow time for a fix before public
disclosure.

## Data handling at a glance

| Aspect | Behavior |
|---|---|
| Network access | **None.** `logprep` makes no outbound connections and has no telemetry or update check. |
| Dependencies | None beyond the Go standard library (no third-party modules at build or run time). |
| GUI listener | Local HTTP server bound to `127.0.0.1` on a random port by default. One embedded page; no CDN, fonts, or external scripts. |
| Where output goes | Only to the bundle folder/ZIP you select (`--out`, GUI "Save bundles under"). Default GUI parent is `%USERPROFILE%\Documents\logprep`. |
| Registry access | Read-only queries under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` for OS name/build. |
| Event Log access | Standard Windows Event Log API (`wevtapi.dll`) with the privileges of the current user. |
| Running elevated | Optional; only widens which channels/files are readable. The bundle records `elevated: true/false`. |
| AI calls | `logprep` never calls an AI service. Sharing the bundle is entirely your action. |

## What a bundle can contain

A bundle is a snapshot of real system logs and can include:

- Windows Event Log messages and event data (host names, user names or SIDs, process IDs, service
  names, file paths, IP addresses, domain names, error details);
- decoded excerpts of log files discovered in the catalog, under AppData/ProgramData, or in folders you
  scanned (application logs, installer logs, crash report key/value text, …);
- metadata: host name, `DOMAIN\user`, OS version/build, time zone, elevation state, collection options,
  original file paths (`manifest.json → artifacts[].original_path`), file timestamps and SHA-256 of
  included text;
- your issue description if you provided one (`prompt.md` and paste packs; `manifest.json → prompt`
  holds only booleans).

Binary artifacts (`.dmp`, `.etl`, LevelDB files) are **not** copied; only their path, size, and
timestamp are recorded.

## Redaction

### What is scrubbed by default (`--redact=true`)

Common secret patterns in event messages, EventData, decoded log text, and issue text:

- PEM private key blocks;
- credentials in URLs (`scheme://user:password@host`);
- `Bearer` / `Basic` authorization values;
- `password` / `passwd` / `pwd` / `passphrase` / `secret` / `client secret` / `api key` / `access key` /
  `token` / `auth token` / `access token` / `refresh token` / `private key` key/value pairs;
- AWS access key IDs (`AKIA…`, `ASIA…`), JWTs, GitHub tokens, OpenAI-style `sk-…` keys, Google API keys
  (`AIza…`), Slack tokens (`xox…`).

Replaced values become `[REDACTED]` or `[REDACTED_<KIND>]` (for example `[REDACTED_JWT]`).

### Optional PII redaction (`--redact-pii=false` by default)

Masks email addresses (`[EMAIL]`), MAC addresses (`[MAC]`), and IPv4 addresses (`[IP]`) in the same
content.

### What is *not* redacted

- **Original file paths and options in `manifest.json`.** `original_path`, `scan_roots`, and
  `catalog_overlay` are kept verbatim so you (and the AI) can map short `logs/...` IDs back to real
  files and run follow-up commands. Profile paths typically contain your user name.
- Host name, `DOMAIN\user`, OS details, event SIDs, process IDs, service names, domain names and
  hostnames in log content.
- Anything outside the listed patterns. Redaction is regex-based and best-effort: custom application
  formats, unusual encodings, or secrets split across lines/records can be missed.
- Files that were not matched by discovery are never read, so they are not in the bundle at all.

The exact patterns are listed in [docs/BUNDLE_FORMAT.md §13](docs/BUNDLE_FORMAT.md#13-redaction).
Use `--redact=false` only when the bundle will never leave a trusted local environment.

## Recommendations before sharing a bundle

- Keep secret scrubbing enabled (default); add `--redact-pii` when sharing outside your team.
- Review `START_HERE.md` and `digest.md` (they show host/user/OS, original paths, and highlight lines)
  before upload.
- Treat bundles like sensitive incident data: share through approved channels, prefer providers with
  suitable data-handling terms, and use local/self-hosted models for sensitive environments.
- Collect narrower scopes when possible: a shorter window, specific levels (`--levels error,critical`),
  `--files=false`, or skipping auto-discovery (`--discover=false`).
- Delete bundles and downloaded ZIPs when no longer needed.
- **Log content is untrusted input.** Logs can contain attacker-controlled text. Treat unusual
  instructions found inside log lines as data, not as commands, and review proposed remediation
  commands before running them.

## GUI security notes

- The GUI has no authentication and is intended for the local machine only. Binding it to a
  non-loopback address (`--addr 0.0.0.0:8080`) exposes the collection endpoints and bundle previews to
  the network — only do that in an environment where you accept that risk.
- `POST` endpoints require `Content-Type: application/json`; requests are capped at 1 MiB.
- Previews are limited to a fixed allowlist of files in the latest bundle (`START_HERE.md`,
  `digest.md`, `prompt.md`, `timeline.md`, `manifest.json`); arbitrary paths are rejected.
- Download and "Open folder" operate only on the result of the latest collection.
- The browser UI renders all dynamic values with `textContent` (no HTML injection from log content).

## Dependencies and supply chain

- `go.mod` has **no requirements**; builds use only the Go standard library.
- CI runs on GitHub-hosted `windows-latest` runners using `actions/checkout` and `actions/setup-go`.
- Release binaries are produced by `go build` from the tagged source; you can rebuild them yourself
  with the same Go version.
