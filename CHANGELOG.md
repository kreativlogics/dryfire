# Changelog

## 0.2.0

- Tool names are never masked: MCP tools that carry a connector ID (`mcp__<uuid>__tool`) keep their name in
  `scan` and in reports. Paths that hold a session ID stay readable; real secrets are still masked.
- The home folder is masked in every form Claude Code writes it in, including project folder names
  (`-Users-<name>-...`) and `/private/tmp/claude-<uid>/...`; a neighbour such as `/Users/<name>.other` is left
  alone. A home path at the end of a sentence (`/Users/<name>.`) and in another case (`/USERS/<NAME>`) is masked
  too, and so is a slash-split key beside a session ID.
- `--out` refuses Claude Code's settings folders (`~/.claude`, `$CLAUDE_CONFIG_DIR`, any `.claude` folder) and
  instruction files (`CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `.mcp.json`); `--force` replaces only an earlier
  dryfire report. The `replay` skill writes to `~/dryfire-report.md`, outside any project.
- The report header says how much history was found ("History: 10 of the 365 days asked") and, when it is less
  than asked, that Claude Code keeps transcripts 30 days unless `cleanupPeriodDays` is raised.
- No OS sandbox (Linux, or no `sandbox-exec`): a hook replay stops with exit code 4 unless your own settings say
  `sandbox env`; the `--sandbox env` flag alone does not loosen `auto`. Rule packs still run. When a hook does run
  that way, the report header says it had your files and network.
- `detect` reads settings and installed plugins under `$CLAUDE_CONFIG_DIR` (hook IDs `settings:config-dir#...`).
- `--out` writes the full report to the file and prints it without examples. The `replay` skill uses that, so
  past commands reach the conversation only when you ask for examples, and then for the current project.
- `doctor` and `--checkrein` say how to install checkrein or pass a checkout. The approve command uses `~` (or `$HOME` inside a
  quoted word) and leaves out `--data` when it is the default; `--out` errors mask the home folder.
- Report notice: secrets and the home folder are masked; check the examples before you share a report.
- A `claude plugin eval` suite for the two skills (`evals/`).
- Rule mining is no longer planned.
- Needs Claude Code 2.1.332 or newer (the version it is tested with).

## 0.1.0 (2026-11-25)

First version.

- Replay any PreToolUse hook command against past Claude Code transcripts: sandboxed per call (temp HOME and
  folders, clean environment, time limit with process-group kill, macOS `sandbox-exec`), opt-in approval per hook bound to the content of every file it names (up to 256 MB in all; past that it cannot be approved), paths and folders set in a variable first included (`cd "$D"`, `for D in ...` and `${D:-/dir}` too), output redirection targets left out (unless the line has a quoted or escaped `>`); processes a hook leaves behind are ended;
  a hook that keeps timing out is stopped.
- Rule formats evaluated in-process: dryfire JSON packs, destructive_command_guard YAML packs, cc-safety-net
  rulebooks (v1, v2, `rule.json`, older inline config) with their own tests replayed as a self-check.
- checkrein adapter: builds checkrein's hook at any preset, with a copy of the user's config.
- Report in Markdown or JSON: headline "would have blocked N of M", per-rule counts, rate per active day, first and
  last date, masked samples, by tool, by folder, combined decision and differences between guards.
- `detect`, `scan`, `approve` commands; settings tool with show, explain, set, unset, init, approve, doctor; layered
  settings where project files and run flags can only tighten.
- Self-guard hook: approvals and settings changes ask the user and are denied unattended; writes into dryfire's own
  folders are denied; a run that moves `HOME` or `CLAUDE_PLUGIN_DATA` asks, launchers such as `arch`, `flock`,
  `env -S` and `find -exec` are seen through, and a line it cannot follow that names dryfire and a changing
  subcommand asks, as does a run with no subcommand on the line.
- Reports, `detect`, `approve --list` and the settings view mask secrets with your `redact_patterns` too.
- The scripts write no bytecode, so the installed plugin folder stays exactly as shipped.
- Skills: `replay`, `config`.
