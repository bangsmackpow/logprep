# Using logprep Bundles with AI Assistants

A logprep bundle is built to be handed to an AI assistant (ChatGPT, Gemini, DeepSeek, Claude, a local
model, or your own agent) together with a description of your problem. This guide explains how to do
that effectively, what the assistant sees, and how to keep the exchange productive and private.

## Contents

1. [The 60-second workflow](#1-the-60-second-workflow)
2. [Choose an upload mode](#2-choose-an-upload-mode)
3. [Fill in the issue, not just the prompt](#3-fill-in-the-issue-not-just-the-prompt)
4. [Example session](#4-example-session)
5. [How the assistant is instructed to work](#5-how-the-assistant-is-instructed-to-work)
6. [What the assistant can and cannot know](#6-what-the-assistant-can-and-cannot-know)
7. [Follow-up questions that get results](#7-follow-up-questions-that-get-results)
8. [Privacy checklist](#8-privacy-checklist)
9. [Automating the flow (APIs and agents)](#9-automating-the-flow-apis-and-agents)
10. [Troubleshooting the AI exchange](#10-troubleshooting-the-ai-exchange)

---

## 1. The 60-second workflow

1. Collect a bundle with your problem description already filled in:
   - **GUI:** type the problem into the issue box at the top of the form, click **Collect logs**.
   - **CLI:** `logprep.exe collect --problem "…" --context "…" --instructions "…"`.
   - Or leave it blank and edit `prompt.md` afterwards.
2. Open the AI chat. Attach the ZIP (`lp-<HOST>-<YYMMDD>-<HHMMSS>.zip`) or the bundle files.
3. Paste the contents of `prompt.md` as your message (it already contains your issue). Send.
4. Ask follow-ups grounded in the evidence it cites. If something is missing, it tells you what to
   collect next.

## 2. Choose an upload mode

### A. File upload (preferred when available)

Attach the **ZIP** (or all files in the bundle folder) and paste `prompt.md` as the message text.

- If the assistant can only open a limited number of files, attach in this order:
  1. `prompt.md` (the message itself), `START_HERE.md`, `manifest.json`
  2. `digest.md`
  3. `timeline.md`
  4. relevant `logs/...` files (the digest's highlights point to them)
  5. `events.jsonl` if the assistant can process JSON Lines (many can; otherwise `timeline.md` and
     `digest.md` carry the same events in text form)
- The ZIP preserves folder structure; assistants that unzip and browse files can follow references like
  `logs/cbs/CBS.log` and `manifest.json → artifacts[]`.
- If the assistant supports project/workspace uploads, the whole folder works too.

### B. Paste-only chats

Paste in this order:

1. `prompt.md`
2. `paste/paste-01.md`, `paste-02.md`, … in numeric order

Paste packs start with `prompt.md`, then `digest.md`, then `timeline.md`, then the highest-priority log
files, cut at `--paste-bytes` (default 100,000 bytes) per pack. Check `START_HERE.md` → **Paste packs**
to see how many files are covered; if your collection is large, the packs may cover only the prompt,
digest, and part of the timeline. For full fidelity use upload mode, or increase
`--max-paste-packs` / lower `--paste-bytes`, or ask for a narrower window (for example `--days 1
--levels error,critical`) so the important parts fit into the packs.

### C. Local or agent tools

If your tool can read a folder or run tools over files (agentic IDE assistants, code interpreters, MCP
clients), give it the bundle folder path and use `prompt.md` as the instruction. `manifest.json` is
valid JSON and `events.jsonl` is valid JSON Lines, so scripts can query them directly. See
[section 9](#9-automating-the-flow-apis-and-agents).

## 3. Fill in the issue, not just the prompt

`prompt.md` has a **My issue** section with three optional blocks:

| Block | What makes it useful | Example |
|---|---|---|
| **Problem / question** | What is wrong, exact error text/codes, which app or feature | `Outlook closes when opening PDF attachments since Tuesday; Event Viewer shows Application Error 1000 for OUTLOOK.EXE (module KERNELBASE.dll, 0xc0000005).` |
| **When it started / recent changes** | Timeframe, updates/driver installs, scope and triggers | `Started right after the Dec 16 update; happens only on the first open after login; PDFs on network shares only.` |
| **Extra instructions for the AI** | Desired focus, constraints, what you can run | `Check WER reports for OUTLOOK.EXE and correlated AppCrash events. I can run PowerShell as administrator. Keep the fixes reversible; list the exact reg keys/commands.` |

Tips:

- **Be specific and factual.** Error codes, app names, event IDs you already saw, and “what changed”
  save the AI a round of guessing.
- **Say what you want back** when you have constraints (no reboots, no registry edits, only commands I
  can run as standard user, explain for a non-expert, etc.).
- **One issue per bundle** is easiest; for several problems, collect again or ask separate questions.
- The text is redacted like the rest of the bundle (secrets scrubbed; PII if `--redact-pii` was on).
  Don't paste passwords or tokens — they will be replaced with `[REDACTED]` anyway.
- `manifest.json → prompt` tells the AI (and you) which blocks were included:
  `problem_included`, `context_included`, `instructions_included`.

## 4. Example session

**You enter in the GUI / CLI:**

- Problem / symptom: `My monitor flickers and the screen goes black for a second after the PC resumes from sleep. Sometimes the display stays off until I reboot. Started after this week's updates.`
- When it started / recent changes: `First noticed Dec 17 after the cumulative update and a GPU driver update installed the same evening. Happens every resume now.`
- Extra instructions for the AI: `Look at display/GPU related events, power management, and crash dumps. I can run PowerShell as admin. Suggest the least invasive fixes first.`

**Message to the chat:**

> *(paste the contents of `prompt.md`; the issue above is already inside it)*

**Attach:** `lp-PC1-261217-091530.zip`

**What a good answer looks like (structure, not fabricated content):**

1. Rankings of likely causes, each tied to something real in the bundle — e.g. a specific cluster in
   `digest.md`, a timestamp in `timeline.md`, or a line in `logs/...` — quoting the evidence.
2. A compact timeline pulled from the events (driver install/update events, `Display`/`nvlddmkm`
   errors, power transitions, reboots).
3. A resolution plan ordered from safest, with exact commands, expected effects, and rollback steps.
4. How to verify (what should disappear from the logs; what to watch next resume).
5. Data it still wants (e.g. the Security log, a dump file, more days) and how to get it.

If the answer is vague and cites nothing, ask it to **quote the exact events/file lines** it is basing
each claim on. The bundle rewards evidence-backed answers.

## 5. How the assistant is instructed to work

`prompt.md` sets the role (senior Windows systems engineer / incident responder) and gives four
instructions:

1. Start with `digest.md` — ranked error clusters, notable crash/reboot/disk/NTFS/service-failure
   signals, channel counts, per-file highlights.
2. Use `timeline.md` (or paste packs) for chronological context and `logs/...` for raw excerpts;
   `events.jsonl` holds full normalized events including EventData.
3. Correlate Event Viewer entries with log files by timestamp; prefer evidence over guesses.
4. If the bundle is truncated or missing something (for example the Security channel was skipped
   without elevation), say what to collect next and how.

And it asks for five deliverables: ranked root causes with evidence, a timeline, a resolution plan with
risks, verification steps, and open questions / missing data. It also tells the model not to invent log
entries and to label weak evidence as a hypothesis.

You can edit `prompt.md` to add your own rules (for example “respond in German”, “only suggest changes
that don't require a reboot”, “give me a PowerShell script at the end”). The bundle files stay the same.

## 6. What the assistant can and cannot know

The bundle is explicit about its coverage; a good assistant will use these signals rather than assume
completeness.

**The assistant sees:**

- Event Log events for the selected levels inside the window from classic channels plus enabled
  Admin/Operational channels (unless restricted by `--channels`), with provider-rendered messages and
  EventData. Every queried channel and its status is in `manifest.json → event_log.channels`.
- Decoded excerpts of discovered log files (the catalog, loose discovery under AppData/ProgramData, and
  any `--scan` folders), tail-limited per file and budgeted in total; each artifact's status,
  truncation flag, encoding, line counts, and SHA-256 are in `manifest.json → artifacts[]`.
- Presence-only entries for crash dumps (`.dmp`) and Windows Update ETW traces (`.etl`) — paths, sizes,
  timestamps.
- The collection context: host, OS build, user, elevation, window, options, notes, redaction counts.

**The assistant does not see:**

- The contents of binary artifacts (dumps, ETLs, LevelDB files). It sees only their metadata.
- Events outside the window or excluded levels; events dropped beyond caps (flagged in the manifest and
  digest).
- Log files not modified within the window, binary-looking files, files matched by excluded directories
  or extensions, or files beyond the total size budget (`status: skipped`).
- Security/restricted channels when the collection ran without elevation (listed as `skipped`).
- Original directory layout under `logs/` — names are shortened. It can map short IDs back through
  `manifest.json → artifacts[].original_path`.
- Unredacted secrets (replaced with `[REDACTED…]`) or PII unless `--redact-pii` was on for emails/MACs/
  IPv4s.
- Anything about the machine beyond what was collected — no live access, no registry dumps, no running
  processes.

Tell the assistant if you collected elevated or not if you paste files selectively; `START_HERE.md`,
`digest.md`, and `manifest.json` already say so when included.

## 7. Follow-up questions that get results

- “Show me the full evidence for hypothesis #2 — quote the exact events with timestamps and record IDs,
  and the relevant lines from the log file it references.”
- “Search `events.jsonl` / `timeline.md` for events within ±10 minutes of `<timestamp>` and explain
  what happened in order.”
- “Look at `logs/<path>` and find the first error in the chain; what caused the subsequent failures?”
- “Which channels or files are missing or truncated that would change your conclusion? Give me the
  exact `logprep` command to collect them.”
- “Turn the resolution plan into a PowerShell script with checks and rollback steps.”
- “What should I watch in the Event Viewer after applying the fix to confirm it worked?”
- For a new symptom found midway: start a fresh chat with a new bundle (with the new symptom text) or
  ask a focused follow-up against the same uploaded files.

When a follow-up needs data the bundle lacks, collect a targeted second bundle, for example:

```powershell
# Elevated, focused window, include Info events for a noisy channel investigation
.\logprep.exe collect --since "2026-12-17 18:00" --until "2026-12-17 19:30" --levels critical,error,warning,info `
  --problem "Follow-up: driver install around 18:20" --out .\followup
```

## 8. Privacy checklist

Bundles are diagnostic snapshots of a real machine. Before uploading:

- [ ] Keep secret scrubbing on (default). Consider `--redact-pii` when sharing outside your team; it
      masks emails, MAC and IPv4 addresses in messages, event data, logs, digest, and issue text.
- [ ] Skim `digest.md` and `START_HERE.md` — they show host name, OS build, user/domain, original file
      paths, and the highlighted log lines.
- [ ] Remember `manifest.json` keeps `original_path` values and options unredacted (including user
      names in profile paths) because they are needed for follow-up commands.
- [ ] Use `--files=false` or a narrower window to reduce scope on request; use `--redact=false` only
      for a local-only, trusted destination, and prefer deleting bundles once you are done.
- [ ] Check the AI provider's data-handling terms, or use a local/self-hosted model for sensitive
      environments.

Details of the redaction rules: [BUNDLE_FORMAT.md §13](BUNDLE_FORMAT.md#13-redaction); privacy model:
[SECURITY.md](../SECURITY.md).

## 9. Automating the flow (APIs and agents)

`logprep` does not call any AI service itself, by design. The bundle is a stable, plain-file interface
that scripts and agents can consume:

- **Programmatic chat completion:** put `prompt.md` in the system/developer message (or first user
  message), attach or inline `digest.md`, `START_HERE.md`, and `manifest.json`, then include
  `timeline.md` and highlighted `logs/...` files as context or as retrievable tool results.
- **Structured input:** parse `manifest.json` (valid JSON) to decide which files to send; stream
  `events.jsonl` line by line and filter by level, provider, channel, or time before passing events to
  a model. Each line is self-contained.
- **Agent tools:** an agent with file access can read the bundle folder directly and use
  `manifest.json` to map short `logs/...` IDs to original paths; `prompt.md` already tells it the
  workflow.
- **Repeatable pipeline:**
  1. `logprep.exe collect --quiet --zip --problem-file issue.txt --out C:\cases\run-001`
  2. read `C:\cases\run-001\manifest.json` for totals, gaps, and file list
  3. send `prompt.md` + `digest.md` (+ `timeline.md` or filtered events) to your model
  4. keep the model's answer alongside the bundle; include the manifest hash/metadata for audit.

Because the bundle is deterministic and the prompt text is plain markdown, the same bundle yields
consistent inputs across ChatGPT, Gemini, DeepSeek, Claude, and local models. Very long `timeline.md` /
`events.jsonl` files may exceed a model's context window — prefer `digest.md` + targeted excerpts, or
tighten the window to a few hours for deep dives.

## 10. Troubleshooting the AI exchange

| Symptom | Fix |
|---|---|
| “I don't see any files / attachments” | The chat did not receive the upload. Paste `prompt.md` + `paste/paste-01.md`, … or attach the ZIP again. |
| The AI guesses without citing logs | Ask it to cite `file`, timestamp, provider/event ID, record ID, and quote lines. The prompt asks for this; remind it. |
| The AI says data is missing | Check the model's list against `digest.md` → *Channels not collected* / *Log files not included* and `manifest.json → notes`. Common cause: no elevation (Security log skipped), narrow window, or a truncated channel. Re-collect with the suggested flags. |
| Paste packs ran out before the log files | Upload the bundle instead, or collect a narrower window/levels, or raise `--max-paste-packs` and lower `--paste-bytes`. |
| `prompt.md` still has the placeholder | The issue fields were empty when you collected. Edit `prompt.md` (replace the `Symptom / question` line) or re-run with `--problem` / the GUI fields. |
| The AI wants original file paths | Point it to `manifest.json → artifacts[].original_path` (the `logs/` names are shortened). |
| Secrets appear in output | Redaction is pattern-based. Delete the bundle/chat, tighten the input, and re-collect with `--redact-pii`; avoid pasting credentials in issue text. |
| Answers are too generic | Give more specific “Problem” and “When it started / recent changes” text; narrow `--since/--until` around the incident; include `--scan` for the app's own log folder. |
