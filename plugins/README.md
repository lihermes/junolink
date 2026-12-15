# Worker plugins

Adding a coding-agent CLI as a JunoLink worker takes **one JSON file** in the
`plugins/` directory next to `junolink.config.json` — no core change.

```json
{
  "name": "mybot",
  "description": "My coding agent",
  "command": ["C:/path/to/mybot.exe"],
  "session": {
    "idPattern": "conversation_id[\"':= ]+([A-Za-z0-9_-]+)",
    "resumeArgs": ["--conversation", "{id}"],
    "insertAt": 0
  },
  "usagePattern": "total_tokens[\"':= ]+(\\d+)",
  "dangerousPatterns": ["wipe-everything"]
}
```

Fields:

- `name` — the command name callers dispatch (`POST /exec {"command":"mybot",...}`).
- `command` — fixed argv prefix actually spawned (no shell). Use this to point
  at a real executable or `["node", "path/to/cli.js"]` for npm shims on Windows.
- `session.idPattern` — regex with one capture group extracting the session /
  conversation id from the worker's stdout/stderr. The bridge stores it on the
  job (`sessionId`); the next dispatch passes `session:{id,turns}` and the
  bridge inserts `resumeArgs` (with `{id}` substituted) at `insertAt`
  (or after the token named by `insertAfter`, e.g. codex `exec resume <id>`).
  Resuming "most recent" (`--last` / `--continue`) is rejected by design:
  parallel jobs would cross sessions. Sessions reset after
  `sessionMaxTurns` (default 10) because history is re-billed every turn.
- `usagePattern` — regex capturing token usage; accumulated per worker in
  `/quota` and `quota.updated` events.
- `dangerousPatterns` — extra regexes held for approval, on top of built-ins.

Plugin files are trusted local config (same trust level as `execCommands`).
They load at startup and on config hot-reload. `GET /plugins` lists them.

Built-in session adapters (no file needed): `codex`
(`codex exec --json` → `thread_id`, resume via `exec resume <id>`) and `agy`
(`conversation_id`, resume via `--conversation <id>`).

Examples in this folder (`kimi.json.example`, `cursor.json.example`) are
**templates, not verified adapters**: rename to `kimi.json` / `cursor.json`,
fix `command` to the real install path, and confirm the CLI's headless +
session flags against its `--help` before dispatching real work.
