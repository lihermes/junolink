# JunoLink

A tiny, zero-dependency bridge that gives your AI agent hands on your PC — safely.

JunoLink is a single-file Node.js server (no `npm install`, nothing to build) that exposes a small HTTPS API over your private network: read, search, and write files inside allowlisted directories, and dispatch long-running coding-agent tasks (Codex, Cursor, …) as async jobs. It was built so a cloud orchestrator agent can dispatch work to a dev machine, then verify the result by reading the diff — without ever handing over a shell.

## Why

Multi-agent workflows break at the machine boundary: your orchestrator lives in the cloud, your code lives on your PC. The usual fixes are too broad (SSH, remote desktops, screen-scraping) or too fragile (copy-pasting between chat windows). JunoLink is the narrow middle: a token-authenticated API with hard guardrails, designed to be driven by an agent and audited by a human.

## Security model

- **Bearer-token auth** on every request, with constant-time comparison. Tokens shorter than 32 characters are rejected at startup.
- **Directory allowlist ("roots").** Every file operation is confined to a configured root. Path traversal and symlink escapes are blocked. Roots are read-only unless you explicitly set `"write": true`.
- **Exec is off by default.** When enabled, only allowlisted commands run — no shell, working directory locked to a root, hard timeout. Command aliases map friendly names to real executables (handy on Windows, where tools like `codex` are `.cmd` shims that Node cannot spawn directly).
- **Async jobs, not long-held connections.** `POST /exec` returns `202 + jobId` immediately; poll `GET /exec/status` for the result. A 10-minute agent task never holds an HTTP connection open, so proxy idle timeouts can't kill it mid-flight.
- **Stdin is closed** for spawned commands, so headless agents never hang waiting for terminal input.
- **Private by construction.** Binds to your Tailscale address (or loopback), TLS via `tailscale cert`. It is never meant to face the public internet.
- **Audit log** of every request, plus size caps on reads (2 MiB) and writes (10 MiB) by default.

## Quick start

Requirements: Node.js 18+. Tailscale recommended for the network layer.

```bash
cp config.example.json junolink.config.json
# edit junolink.config.json: set a long random token and your roots
node junolink.js
```

For TLS over Tailscale:

```bash
tailscale cert your-machine.your-tailnet.ts.net
# point "tls.cert" / "tls.key" in the config at the generated files
```

Check it's alive:

```bash
curl -H "Authorization: Bearer <your-token>" https://your-machine.your-tailnet.ts.net:7788/health
```

## API

All endpoints require `Authorization: Bearer <token>`. File endpoints take a `root` name from your config.

| Endpoint | Description |
|---|---|
| `GET /health` | Service version, configured roots, exec status |
| `GET /list?root=<name>&path=/` | List a directory inside a root |
| `GET /read?root=<name>&path=<file>` | Read a file (size-capped) |
| `GET /search?root=<name>&path=/&q=<text>` | Recursive text search inside a root |
| `POST /write` | Write a file (writable roots only) |
| `POST /exec` | Start an allowlisted command as an async job → `202 {jobId}` |
| `GET /exec/status?job=<jobId>` | Poll a job: status, exit code, stdout/stderr |
| `GET /exec/list` / `GET /exec/stream?job=` / `POST /exec/cancel` | Job list, SSE live output, cancel |
| `POST /exec/approve` | Approve/reject a job held by the dangerous-command guard |
| `GET /watch?root=&path=` | SSE file-change events inside a root |
| `GET /status` / `GET /dashboard` / `GET /metrics` / `GET /quota` | Health, cert days left, queue, per-worker usage |
| `GET /events?since=<seq>&wait=<sec>` | Unified event log (job lifecycle, verify verdicts, file changes, approvals, cert warnings, quota); monotonic seq, optional long-poll |
| `GET /plugins` | Loaded worker plugins (see `plugins/README.md`) |
| `GET /stat?root=&path=` | File size + sha256 (resumable upload check) |
| `POST /screenshot` / `POST /notify` | Windows screenshot (base64 PNG) / balloon notification |

## How it gets used

A typical dispatch loop:

1. The orchestrator calls `POST /exec` with a task for a coding agent (`codex exec --sandbox workspace-write "…"`).
2. It polls `/exec/status` until the job finishes.
3. It reads the resulting `git diff` through the same bridge and accepts or rejects the change against written acceptance criteria.
4. Accepted work is committed; every step lands in the audit log and a shared dispatch ledger.

The bridge is deliberately replaceable: the protocol is plain files and HTTP, so any agent that can make a request can drive it, and the workbench keeps running locally even if the orchestrator goes away.

## Lessons baked in

- **Long tasks must be async.** Holding an HTTP connection open for a multi-minute agent run gets severed by proxy idle timeouts (~2 min). Job IDs + polling fixed it permanently.
- **Close stdin.** `codex exec` detects a piped stdin and waits for "additional input" forever. Spawning with `stdio: ['ignore', …]` makes headless dispatch reliable.
- **Windows shims bite.** npm-installed CLIs are `.cmd` files that `spawn` can't launch without a shell. Alias mapping (`"codex": ["node", "…/codex.js"]`) keeps the no-shell guarantee intact.

## Configuration

See `config.example.json`. Key fields: `token`, `port`, `bind` (`"tailscale"`, `"loopback"`, or an address), `tls`, `roots`, `allowExec`, `execAllowlist`, `execCommands` (alias → argv), `execTimeoutMs`, `maxReadBytes`, `maxWriteBytes`, `skipDirs`, `auditLog`.

## License

MIT

## v0.4.1 (2026-12-15)

- Async file operations: list/read/search no longer block the event loop (the old sync search could wedge the whole bridge).
- Job management: `GET /exec/list`, `POST /exec/cancel`, status polling returns only the output tail by default.
- Live output streaming: `GET /exec/stream?job=<id>` (Server-Sent Events) replays buffered output, then streams stdout/stderr chunks as they arrive.
- Binary writes: base64 content with `append` for chunked uploads.
- `GET /metrics`: request counts, auth failures, running jobs, memory.
- Audit log rotation: `auditMaxBytes` (default 10 MB) / `auditKeep` (default 5).
- `junolink-watchdog.js`: health-probe supervisor that restarts the bridge on failure and renews the Tailscale certificate before expiry.
- Hardened server timeouts and connection limits; stray async faults are logged, never fatal.


## v0.5.0

- **Job queue**: same working directory runs serially, different directories in parallel (`maxParallelJobs`, default 2); `POST /exec` accepts `cwd` (relative to root) and optional per-job `verify` command.
- **Dangerous-command guard**: delete-class patterns (e.g. `git reset --hard`, `rm -rf`) are held as `awaiting-approval` until `POST /exec/approve`.
- **Readonly token**: optional `readonlyToken` in config — GET-only access. Optional `allowedSources` IP allowlist; source IPs are recorded in metrics/audit.
- **Resumable writes**: `POST /write` accepts `offset` + per-chunk `sha256`.
- **Config hot reload**: most settings reload on file change; token/port/tls/roots still need a restart.
- **Backup rotation**: `junolink.js.bak*` pruned to `backupKeep` (default 5) at startup.
- Multi-node design notes: see `docs/multi-node.md` (design only).

## v0.6.0

- **Worker session keep**: dispatch with `session:{id,turns}` to resume a
  coding agent by explicit stored id — codex via `exec resume <thread_id>`
  (captured from `codex exec --json`), agy via `--conversation <id>`, plugins
  via their adapter. `--last`/`--continue` are rejected (parallel jobs would
  cross sessions). Sessions reset after `sessionMaxTurns` (default 10).
  Job status returns `sessionId`/`sessionTurns`/`usageTokens`.
- **Event bus**: `GET /events?since=<seq>` (+ `wait` long-poll) streams
  `job.queued/running/done`, `verify.done`, `file.changed` (bridge writes and
  watched roots), `job.awaiting-approval`, `cert.warning`, `quota.updated`.
  Monotonic seq, newest `eventKeep` (500) retained; `truncated` flags gaps.
- **Auto-verify**: after a worker job, the bridge diffs git against a pre-job
  snapshot (changed files, insertions/deletions), auto-detects tests
  (`package.json` test script, `tests/`/`test/` node or pytest) and stores a
  structured `verifyResult {verdict: pass|fail, reasons, diff, test}`.
  Explicit per-job `verify` still works and takes precedence.
- **Phone status page**: responsive `/dashboard` (uptime, queue, cert days,
  quota, recent events). Open it with the **readonly** token:
  `/dashboard?token=<readonlyToken>` — the page strips the token from the URL
  immediately; write endpoints return 403 for that token. Your phone must be
  on the tailnet (Tailscale app) to reach it.
- **Plugins**: one JSON file in `plugins/` adds a worker CLI (command argv,
  session-id pattern + resume args, usage pattern, dangerous patterns) with
  no core change. Kimi/Cursor templates included, marked unverified.
- **Install package**: `install.ps1` / `install.sh` generate a config with
  random full + readonly tokens (UTF-8, no BOM), optionally register a logon
  scheduled task for the watchdog. Existing configs are never overwritten.
