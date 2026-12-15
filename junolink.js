#!/usr/bin/env node
/*
 * JunoLink — a small, auditable file/command bridge that lets your Muse
 * (Juno) reach authorized folders on this computer over your private
 * Tailscale network.
 *
 * Security model:
 *  - Bearer-token auth on every request (constant-time comparison).
 *  - File access is confined to whitelisted root folders; any path that
 *    resolves outside a root (including via ".." or symlinks) is rejected.
 *  - Roots are read-only unless you set "write": true for that root.
 *  - Command execution is OFF unless "allowExec": true, and then only
 *    executables on the allowlist run, without a shell, inside a root.
 *  - Binds to your Tailscale (100.64.0.0/10) address by default, so it is
 *    not reachable from the LAN or the public internet.
 *  - Every operation is appended to an audit log (never file contents,
 *    never the token).
 *
 * Zero dependencies: Node.js built-ins only.
 * Usage:  node junolink.js [path-to-config.json]
 */
'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { spawn, spawnSync } = require('child_process');

const VERSION = '0.6.0';
const STARTED_AT = Date.now();
const METRICS = { requests: 0, errors: 0, authFailures: 0, byOp: {}, workers: {}, sources: {} };
let CONFIG_RELOADED_AT=null, CONFIG_RELOAD_NOTE='token/port/tls/roots require restart';
function metric(op){ METRICS.requests++; METRICS.byOp[op]=(METRICS.byOp[op]||0)+1; }

// ---------- config ----------
const configPath = process.argv[2] || path.join(__dirname, 'junolink.config.json');
let cfg;
try {
  cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
} catch (e) {
  console.error(`[junolink] cannot read config: ${configPath}\n  ${e.message}`);
  console.error('[junolink] copy config.example.json to junolink.config.json and edit it first.');
  process.exit(1);
}

if (!cfg.token || typeof cfg.token !== 'string' || cfg.token.length < 32) {
  console.error('[junolink] refusing to start: config.token must be a random string of at least 32 characters.');
  console.error('[junolink] generate one:  node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
  process.exit(1);
}
if (!Array.isArray(cfg.roots) || cfg.roots.length === 0) {
  console.error('[junolink] refusing to start: config.roots must list at least one authorized folder.');
  process.exit(1);
}

const PORT = cfg.port || 7788;
const MAX_READ = cfg.maxReadBytes || 2 * 1024 * 1024;
const MAX_WRITE = cfg.maxWriteBytes || 10 * 1024 * 1024;
const SKIP_DIRS = new Set(cfg.skipDirs || ['node_modules', '.git', 'library', 'temp', 'build', '.creator', '__pycache__']);
const ALLOW_EXEC = cfg.allowExec === true;
let EXEC_ALLOWLIST = new Set((cfg.execAllowlist || []).map((s) => String(s).toLowerCase()));
// execCommands maps a short alias to a fixed argv prefix, e.g.
//   "codex": ["node", "C:/.../node_modules/@openai/codex/bin/codex.js"]
// This lets Windows .cmd shims run without a shell: the alias is what the
// caller names, the prefix is what actually spawns (no shell, no injection).
const EXEC_COMMANDS = new Map();
if (cfg.execCommands && typeof cfg.execCommands === 'object') {
  for (const [name, argv] of Object.entries(cfg.execCommands)) {
    if (Array.isArray(argv) && argv.length && argv.every((a) => typeof a === 'string')) {
      EXEC_COMMANDS.set(String(name).toLowerCase(), argv);
    }
  }
}
let EXEC_TIMEOUT_MS = cfg.execTimeoutMs || 30000;
let MAX_PARALLEL = cfg.maxParallelJobs || 2;
let DANGEROUS_APPROVAL = cfg.dangerousApproval !== false;
let ALLOWED_SOURCES = Array.isArray(cfg.allowedSources)?cfg.allowedSources:null;
let VERIFY_CFG = cfg.verifyCommand || null;
// v0.6 settings (all optional; defaults apply when absent from user config)
let SESSION_MAX_TURNS = cfg.sessionMaxTurns || 10;
let EVENT_KEEP = cfg.eventKeep || 500;
let AUTO_VERIFY = cfg.autoVerify !== false;
let VERIFY_WORKERS = new Set((cfg.verifyWorkers || ['codex','agy','kimi','cursor']).map(x=>String(x).toLowerCase()));
let CERT_WARN_DAYS = cfg.certWarnDays != null ? cfg.certWarnDays : 14;
let EVENT_WATCH = cfg.eventWatch !== false;
const AUDIT_PATH = cfg.auditLog ? path.resolve(path.dirname(configPath), cfg.auditLog) : null;

const ROOTS = new Map();
for (const r of cfg.roots) {
  if (!r.name || !r.path) { console.error('[junolink] each root needs {name, path}'); process.exit(1); }
  let real;
  try { real = fs.realpathSync(r.path); }
  catch (e) { console.error(`[junolink] root "${r.name}" not found: ${r.path}`); process.exit(1); }
  if (!fs.statSync(real).isDirectory()) { console.error(`[junolink] root "${r.name}" is not a directory: ${r.path}`); process.exit(1); }
  ROOTS.set(r.name, { name: r.name, real, write: r.write === true });
}

// ---------- v0.6: event bus ----------
// Unified in-memory event log. GET /events?since=<seq> returns increments so
// the orchestrator can reconstruct queued->running->done->verify without
// polling every job. seq is monotonic; only the newest EVENT_KEEP are kept.
const EVENTS = [];
let eventSeq = 0;
const eventWaiters = new Set();
function emitEvent(type, data) {
  const ev = { seq: ++eventSeq, t: new Date().toISOString(), type, ...(data || {}) };
  EVENTS.push(ev);
  while (EVENTS.length > EVENT_KEEP) EVENTS.shift();
  for (const w of [...eventWaiters]) { try { w(ev); } catch (_) {} }
  return ev;
}
function handleEvents(req, res, url) {
  const since = Math.max(parseInt(url.searchParams.get('since') || '0', 10) || 0, 0);
  const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || '200', 10) || 200, 1), 1000);
  const waitSec = Math.min(Math.max(parseFloat(url.searchParams.get('wait') || '0') || 0, 0), 25);
  const collect = () => EVENTS.filter((e) => e.seq > since).slice(0, limit);
  const reply = (evs) => send(res, 200, {
    ok: true, events: evs,
    latestSeq: eventSeq,
    oldestSeq: EVENTS.length ? EVENTS[0].seq : eventSeq + 1,
    truncated: EVENTS.length > 0 && since < EVENTS[0].seq - 1,
  });
  const now = collect();
  if (now.length || waitSec <= 0) return reply(now);
  // Long-poll: wake on the next event or after waitSec.
  let done = false;
  const finish = () => { if (done) return; done = true; eventWaiters.delete(onEv); clearTimeout(timer); reply(collect()); };
  const onEv = () => finish();
  const timer = setTimeout(finish, waitSec * 1000);
  eventWaiters.add(onEv);
  req.on('close', () => { done = true; eventWaiters.delete(onEv); clearTimeout(timer); });
}

// ---------- v0.6: worker plugins ----------
// A plugin is one JSON file in <config-dir>/plugins/<name>.json:
//   { "name":"kimi", "description":"...",
//     "command":["C:/path/kimi.exe"],           // fixed argv prefix, no shell
//     "session":{ "idPattern":"conversation_id[\\\"':= ]+([A-Za-z0-9_-]+)",
//                 "resumeArgs":["--conversation","{id}"], "insertAt":0 },
//     "usagePattern":"total_tokens[\\\"':= ]+(\\d+)",
//     "dangerousPatterns":["..."] }
// Adding a worker = drop the file + restart (or touch config to hot-reload).
// No core change needed. Plugin files are trusted local config, same trust
// level as execCommands in the main config.
const PLUGINS = new Map();
function loadPlugins() {
  PLUGINS.clear();
  const dir = path.resolve(path.dirname(configPath), cfg.pluginsDir || 'plugins');
  let files = [];
  try { files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')); } catch (_) { return; }
  for (const f of files) {
    try {
      const p = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
      if (!p.name || !Array.isArray(p.command) || !p.command.length) continue;
      p.name = String(p.name).toLowerCase();
      PLUGINS.set(p.name, p);
    } catch (e) { console.error('[junolink] bad plugin ' + f + ': ' + e.message); }
  }
}
loadPlugins();

// Built-in session adapters (codex / agy). Plugins may override by name.
// Resume is ALWAYS by explicit stored id; --last/--continue are rejected
// because parallel jobs would cross sessions.
const BUILTIN_SESSIONS = {
  codex: {
    idPatterns: [/"thread_id"\s*:\s*"([^"]+)"/, /\bthread_id[:= ]+([A-Za-z0-9_-]{8,})/],
    resumeArgs: ['resume', '{id}'], insertAfter: 'exec',
    // `codex exec resume` rejects exec-only options (e.g. --sandbox, verified
    // live 2026-12-15) and wants options BEFORE the session id:
    //   codex exec resume --json --model M <thread_id> "<prompt>"
    // The resumed thread keeps its original sandbox/approval settings.
    buildResume(args, id) {
      const i = args.indexOf('exec');
      const rest = i >= 0 ? args.slice(i + 1) : args.slice();
      const keep = [], prompt = [];
      const keepVal = new Set(['-m', '--model', '-c', '--config']);
      const dropVal = new Set(['-s', '--sandbox', '-C', '--cd', '--add-dir', '-o', '--output-last-message', '--output-schema', '-i', '--image']);
      for (let k = 0; k < rest.length; k++) {
        const a = rest[k];
        if (prompt.length) { prompt.push(a); continue; }
        if (a === '--json' || a === '--skip-git-repo-check') keep.push(a);
        else if (keepVal.has(a)) { keep.push(a); if (k + 1 < rest.length) keep.push(rest[++k]); }
        else if (dropVal.has(a)) { k++; }
        else if (a.startsWith('-')) { /* drop unknown exec-only flag */ }
        else prompt.push(a);
      }
      if (!keep.includes('--json')) keep.unshift('--json');
      return ['exec', 'resume', ...keep, id, ...prompt];
    },
  },
  agy: {
    idPatterns: [/"conversation_id"\s*:\s*"([^"]+)"/, /\bconversation_id[:= ]+([A-Za-z0-9_-]{8,})/, /\bconversation[:= ]+([A-Za-z0-9_-]{8,})/],
    resumeArgs: ['--conversation', '{id}'], insertAt: 0,
  },
};
function sessionAdapter(exeBase) {
  const p = PLUGINS.get(exeBase);
  if (p && p.session) {
    return {
      idPatterns: p.session.idPattern ? [new RegExp(p.session.idPattern)] : [],
      resumeArgs: p.session.resumeArgs || [],
      insertAt: p.session.insertAt != null ? p.session.insertAt : 0,
      insertAfter: p.session.insertAfter || null,
    };
  }
  return BUILTIN_SESSIONS[exeBase] || null;
}
function parseSessionId(exeBase, text) {
  const ad = sessionAdapter(exeBase);
  if (!ad) return null;
  for (const re of ad.idPatterns) { const m = text.match(re); if (m) return m[1]; }
  return null;
}
function parseUsage(exeBase, text) {
  const p = PLUGINS.get(exeBase);
  const patterns = [];
  if (p && p.usagePattern) patterns.push(new RegExp(p.usagePattern));
  patterns.push(/"total_tokens"\s*:\s*(\d+)/, /\btokens? used[:= ]+([\d,]+)/i);
  for (const re of patterns) { const m = text.match(re); if (m) return parseInt(String(m[1]).replace(/,/g, ''), 10); }
  return null;
}

// ---------- helpers ----------
let auditQueue = Promise.resolve();
const AUDIT_MAX_BYTES = cfg.auditMaxBytes || 10 * 1024 * 1024;
const AUDIT_KEEP = cfg.auditKeep || 5;
async function rotateAuditIfNeeded() {
  try {
    const st = await fs.promises.stat(AUDIT_PATH);
    if (st.size < AUDIT_MAX_BYTES) return;
    for (let i = AUDIT_KEEP - 1; i >= 1; i--) {
      try { await fs.promises.rename(`${AUDIT_PATH}.${i}`, `${AUDIT_PATH}.${i + 1}`); } catch (_) {}
    }
    await fs.promises.rename(AUDIT_PATH, `${AUDIT_PATH}.1`);
  } catch (_) {}
}
function audit(entry) {
  if (!AUDIT_PATH) return;
  const line = JSON.stringify({ t: new Date().toISOString(), ...entry }) + '\n';
  auditQueue = auditQueue.then(async () => { await rotateAuditIfNeeded(); await fs.promises.appendFile(AUDIT_PATH, line); }).catch(() => {});
}

function tokenRole(req, url) {
  const h = req.headers['authorization'] || '';
  let given = h.startsWith('Bearer ') ? h.slice(7) : '';
  // Query token accepted ONLY for the dashboard page (phone browsers cannot
  // set headers); the page strips it from the URL on load. Use the readonly
  // token for this, never the full token.
  if (!given && url && url.pathname === '/dashboard') given = url.searchParams.get('token') || '';
  const a = crypto.createHash('sha256').update(given).digest();
  const eq=(t)=>!!t&&crypto.timingSafeEqual(a,crypto.createHash('sha256').update(t).digest());
  if (eq(cfg.token)) return 'full';
  if (cfg.readonlyToken && eq(cfg.readonlyToken)) return 'readonly';
  return null;
}
function tokenOk(req){ return !!tokenRole(req); }

function send(res, code, obj) {
  if (res.destroyed || res.writableEnded) return;
  try {
    const body = JSON.stringify(obj);
    res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
    res.end(body);
  } catch (_) { /* client already gone; nothing to do */ }
}

// Resolve a client-supplied relative path inside a root. Returns the absolute
// path, or null if it escapes the root. Existing paths are checked through
// realpath so symlinks cannot escape either.
function resolveInRoot(root, rel) {
  const clean = String(rel || '').replace(/\\/g, '/');
  const abs = path.resolve(root.real, '.' + (clean.startsWith('/') ? clean : '/' + clean));
  const within = (p) => p === root.real || p.startsWith(root.real + path.sep);
  if (!within(abs)) return null;
  try {
    const real = fs.realpathSync(abs);
    return within(real) ? real : null;
  } catch (_) {
    // Path does not exist yet (write target): the parent must exist and stay inside.
    const parent = path.dirname(abs);
    try {
      const parentReal = fs.realpathSync(parent);
      return within(parentReal) ? path.join(parentReal, path.basename(abs)) : null;
    } catch (_) { return null; }
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_WRITE + 1024 * 1024) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function walk(dir, rootReal, depth, out) {
  if (depth > 12 || out.length > 5000) return;
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) walk(full, rootReal, depth + 1, out);
    } else if (e.isFile()) {
      out.push(full);
    }
  }
}

function isProbablyText(buf) {
  const n = Math.min(buf.length, 4096);
  for (let i = 0; i < n; i++) { if (buf[i] === 0) return false; }
  return true;
}

// ---------- handlers ----------
async function handleList(res, root, rel, url) {
  const abs = resolveInRoot(root, rel);
  if (!abs) return send(res, 403, { error: 'path outside authorized root' });
  let st;
  try { st = await fs.promises.stat(abs); } catch (_) { return send(res, 404, { error: 'not found' }); }
  if (!st.isDirectory()) return send(res, 400, { error: 'not a directory' });
  const limit = Math.min(Math.max(parseInt(url.searchParams.get('limit') || '1000', 10) || 1000, 1), 5000);
  const offset = Math.max(parseInt(url.searchParams.get('offset') || '0', 10) || 0, 0);
  const dirents = await fs.promises.readdir(abs, { withFileTypes: true });
  dirents.sort((a, b) => a.name.localeCompare(b.name));
  const page = dirents.slice(offset, offset + limit);
  const entries = await Promise.all(page.map(async (e) => {
    let size = null, mtime = null;
    try { const s2 = await fs.promises.stat(path.join(abs, e.name)); size = s2.size; mtime = s2.mtime.toISOString(); } catch (_) {}
    return { name: e.name, type: e.isDirectory() ? 'dir' : 'file', size, mtime };
  }));
  audit({ op: 'list', root: root.name, path: rel || '/', ok: true });
  return send(res, 200, { root: root.name, path: rel || '/', entries, total: dirents.length, offset, limit, truncated: offset + entries.length < dirents.length });
}

async function handleRead(res, root, rel, url) {
  const abs = resolveInRoot(root, rel);
  if (!abs) return send(res, 403, { error: 'path outside authorized root' });
  let st;
  try { st = await fs.promises.stat(abs); } catch (_) { return send(res, 404, { error: 'not found' }); }
  if (!st.isFile()) return send(res, 400, { error: 'not a file' });
  const offset = Math.max(parseInt(url.searchParams.get('offset') || '0', 10) || 0, 0);
  const want = parseInt(url.searchParams.get('length') || '0', 10) || 0;
  const length = want > 0 ? Math.min(want, MAX_READ) : MAX_READ;
  if (offset === 0 && st.size > MAX_READ && !want) return send(res, 413, { error: `file larger than maxReadBytes (${MAX_READ}); use offset/length` , size: st.size});
  const fh = await fs.promises.open(abs, 'r');
  try {
    const buf = Buffer.alloc(Math.min(length, Math.max(st.size - offset, 0)));
    const { bytesRead } = await fh.read(buf, 0, buf.length, offset);
    const slice = buf.subarray(0, bytesRead);
    audit({ op: 'read', root: root.name, path: rel, bytes: slice.length, offset, ok: true });
    const meta = { root: root.name, path: rel, size: st.size, offset, bytes: slice.length, truncated: offset + slice.length < st.size };
    if (isProbablyText(slice)) return send(res, 200, { ...meta, encoding: 'utf8', content: slice.toString('utf8') });
    return send(res, 200, { ...meta, encoding: 'base64', content: slice.toString('base64') });
  } finally { await fh.close(); }
}

async function handleSearch(res, root, rel, q) {
  if (!q) return send(res, 400, { error: 'missing q' });
  const abs = resolveInRoot(root, rel || '/');
  if (!abs) return send(res, 403, { error: 'path outside authorized root' });
  const deadline = Date.now() + (cfg.searchTimeoutMs || 10000);
  const needle = q.toLowerCase();
  const matches = [];
  let scanned = 0, timedOut = false;
  const stack = [abs];
  while (stack.length && matches.length < 200) {
    if (Date.now() > deadline) { timedOut = true; break; }
    const cur = stack.pop();
    let st;
    try { st = await fs.promises.stat(cur); } catch (_) { continue; }
    if (st.isDirectory()) {
      let dirents = [];
      try { dirents = await fs.promises.readdir(cur, { withFileTypes: true }); } catch (_) {}
      for (const e of dirents) {
        if (e.isDirectory() && !SKIP_DIRS.has(e.name)) stack.push(path.join(cur, e.name));
        else if (e.isFile()) stack.push(path.join(cur, e.name));
      }
      continue;
    }
    if (!st.isFile() || st.size > MAX_READ) continue;
    let buf;
    try { buf = await fs.promises.readFile(cur); } catch (_) { continue; }
    if (!isProbablyText(buf)) continue;
    scanned++;
    if (scanned % 50 === 0) await new Promise((r) => setImmediate(r));
    const lines = buf.toString('utf8').split('\n');
    for (let i = 0; i < lines.length && matches.length < 200; i++) {
      if (lines[i].toLowerCase().includes(needle)) {
        matches.push({ path: path.relative(root.real, cur).split(path.sep).join('/'), line: i + 1, text: lines[i].trim().slice(0, 300) });
      }
    }
  }
  audit({ op: 'search', root: root.name, path: rel || '/', q, matches: matches.length, ok: true });
  return send(res, 200, { root: root.name, q, scannedFiles: scanned, matches, timedOut, truncated: matches.length >= 200 || timedOut });
}

async function handleWrite(req, res) {
  let body;
  try { body = JSON.parse((await readBody(req)).toString('utf8')); }
  catch (_) { return send(res, 400, { error: 'invalid JSON body' }); }
  const root = ROOTS.get(body.root);
  if (!root) return send(res, 404, { error: 'unknown root' });
  if (!root.write) { audit({ op: 'write', root: root.name, path: body.path, ok: false, reason: 'root is read-only' }); return send(res, 403, { error: 'root is read-only (set "write": true in config to enable)' }); }
  if (typeof body.content !== 'string') return send(res, 400, { error: 'content must be a string' });
  const buf = body.encoding === 'base64' ? Buffer.from(body.content, 'base64') : Buffer.from(body.content, 'utf8');
  if (buf.length > MAX_WRITE) return send(res, 413, { error: `content larger than maxWriteBytes (${MAX_WRITE})` });
  const abs = resolveInRoot(root, body.path);
  if (!abs) return send(res, 403, { error: 'path outside authorized root' });
  if (body.sha256) { const h=crypto.createHash('sha256').update(buf).digest('hex'); if(h!==String(body.sha256).toLowerCase()) return send(res,400,{error:'sha256 mismatch',expected:body.sha256,actual:h}); }
  if (Number.isInteger(body.offset) && body.offset>=0) {
    let fh; try{ fh=await fs.promises.open(abs, body.offset===0?'w':'r+'); }catch(_){ fh=await fs.promises.open(abs,'w+'); }
    try{ await fh.write(buf,0,buf.length,body.offset); } finally{ await fh.close(); }
    const st2=await fs.promises.stat(abs);
    audit({op:'write-offset',root:root.name,path:body.path,bytes:buf.length,offset:body.offset,ok:true});
    emitEvent('file.changed',{root:root.name,path:body.path,via:'write-offset',bytes:buf.length});
    return send(res,200,{ok:true,root:root.name,path:body.path,bytes:buf.length,offset:body.offset,size:st2.size});
  }
  if (body.append === true) {
    await fs.promises.appendFile(abs, buf);
    const st2 = await fs.promises.stat(abs);
    audit({ op: 'write-append', root: root.name, path: body.path, bytes: buf.length, ok: true });
    emitEvent('file.changed',{root:root.name,path:body.path,via:'write-append',bytes:buf.length});
    return send(res, 200, { ok: true, root: root.name, path: body.path, bytes: buf.length, size: st2.size });
  }
  const tmp = abs + '.junolink-tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  await fs.promises.writeFile(tmp, buf);
  await fs.promises.rename(tmp, abs);
  audit({ op: 'write', root: root.name, path: body.path, bytes: buf.length, ok: true });
  emitEvent('file.changed',{root:root.name,path:body.path,via:'write',bytes:buf.length});
  return send(res, 200, { ok: true, root: root.name, path: body.path, bytes: buf.length });
}

async function handleExec(req, res) {
  if (!ALLOW_EXEC) { audit({ op: 'exec', ok: false, reason: 'exec disabled' }); return send(res, 403, { error: 'command execution is disabled (set "allowExec": true in config to enable)' }); }
  let body;
  try { body = JSON.parse((await readBody(req)).toString('utf8')); }
  catch (_) { return send(res, 400, { error: 'invalid JSON body' }); }
  const root = ROOTS.get(body.root);
  if (!root) return send(res, 404, { error: 'unknown root' });
  const exe = String(body.command || '');
  const exeBase = path.basename(exe).toLowerCase().replace(/\.exe$/, '');
  const plugin = PLUGINS.get(exeBase) || null;
  const argv = EXEC_COMMANDS.get(exeBase) || (plugin ? plugin.command : null) || (EXEC_ALLOWLIST.has(exeBase) ? [exe] : null);
  if (!exe || !argv) {
    audit({ op: 'exec', root: root.name, command: exe, ok: false, reason: 'not on allowlist' });
    return send(res, 403, { error: `executable not on allowlist: ${exeBase}` });
  }
  let args = Array.isArray(body.args) ? body.args.map(String) : [];
  // Session safety: never resume "most recent" — parallel jobs cross sessions.
  if (args.includes('--last') || args.includes('--continue')) {
    audit({ op: 'exec', root: root.name, command: exe, ok: false, reason: 'implicit session resume forbidden' });
    return send(res, 400, { error: '--last/--continue are forbidden (parallel jobs would cross sessions); pass body.session={id,turns} with the stored session id' });
  }
  // Session resume by explicit id. Turns cap: at SESSION_MAX_TURNS the resume
  // is dropped and a fresh session starts (history is re-billed every turn).
  let sessionInfo = null;
  if (body.session && body.session.id) {
    const turns = parseInt(body.session.turns, 10) || 0;
    const ad = sessionAdapter(exeBase);
    if (!ad || !ad.resumeArgs.length) return send(res, 400, { error: `no session adapter for ${exeBase}` });
    if (turns >= SESSION_MAX_TURNS) {
      sessionInfo = { id: null, turns: 0, reset: true, resetReason: `session turn cap ${SESSION_MAX_TURNS} reached; starting fresh` };
    } else {
      if (ad.buildResume) {
        args = ad.buildResume(args, String(body.session.id));
      } else {
        const resume = ad.resumeArgs.map((a) => a.replace('{id}', String(body.session.id)));
        let at = ad.insertAt != null ? ad.insertAt : 0;
        if (ad.insertAfter) { const i = args.indexOf(ad.insertAfter); at = i >= 0 ? i + 1 : 0; }
        args = [...args.slice(0, at), ...resume, ...args.slice(at)];
      }
      sessionInfo = { id: String(body.session.id), turns };
    }
  }
  let cwdAbs = root.real;
  if (body.cwd) { cwdAbs = resolveInRoot(root, body.cwd); if(!cwdAbs) return send(res,403,{error:'cwd outside root'}); }
  const job = createJob(root, exe, argv, args, cwdAbs, body.verify||null);
  job.session = sessionInfo;
  job.autoVerify = body.autoVerify !== false;
  const danger = dangerousPattern(exe,args);
  if (DANGEROUS_APPROVAL && danger && body.approved!==true) { job.status='awaiting-approval'; job.danger=danger; audit({op:'exec-awaiting-approval',job:job.id,danger}); emitEvent('job.awaiting-approval',{jobId:job.id,command:exe,root:root.name,danger}); return send(res,202,{ok:true,jobId:job.id,status:job.status,danger}); }
  job.status='queued'; emitEvent('job.queued',{jobId:job.id,command:exe,root:root.name,cwd:cwdAbs,sessionId:sessionInfo&&sessionInfo.id||null,sessionReset:!!(sessionInfo&&sessionInfo.reset)}); pumpQueue();
  audit({ op: 'exec-start', root: root.name, command: exe, job: job.id, args });
  return send(res, 202, { ok: true, jobId: job.id, status: job.status, queuePosition: queuePosition(job), session: sessionInfo });
}

// Exec runs as background jobs: POST /exec returns a job id immediately and
// the caller polls GET /exec/status?job=<id>. Long-running commands (coding
// agents) therefore never hold an HTTP connection open, so tunnel/proxy idle
// timeouts cannot kill the dispatch or the service.
const JOBS = new Map();
let jobSeq = 0;
function pruneJobs() {
  const cutoff = Date.now() - 30 * 60 * 1000;
  for (const [id, j] of JOBS) {
    if (j.finishedAt && j.finishedAt < cutoff) JOBS.delete(id);
  }
  while (JOBS.size > 50) JOBS.delete(JOBS.keys().next().value);
}

const DANGER_PATTERNS=[/\brm\s+-[a-z]*r[a-z]*f/i,/\bRemove-Item\b[^\n]*-Recurse/i,/\bdel\s+\/[sq]/i,/\brmdir\s+\/s/i,/\bgit\s+clean\s+-[a-z]*f/i,/\bgit\s+reset\s+--hard/i,/\bformat\s+[a-z]:/i,/\bshutdown\b/i,/\bDROP\s+(TABLE|DATABASE)\b/i];
function dangerousPattern(exe,args){ const t=exe+' '+args.join(' ');
  const extra=[]; const p=PLUGINS.get(path.basename(exe).toLowerCase().replace(/\.exe$/,''));
  if(p&&Array.isArray(p.dangerousPatterns)) for(const pat of p.dangerousPatterns){ try{extra.push(new RegExp(pat,'i'));}catch(_){} }
  const m=[...DANGER_PATTERNS,...extra].find(r=>r.test(t)); return m?String(m):null; }
function queuePosition(job){ const q=[...JOBS.values()].filter(j=>j.status==='queued'); const i=q.indexOf(job); return i<0?0:i+1; }
function pumpQueue(){
  for(const job of JOBS.values()){
    const running=[...JOBS.values()].filter(j=>j.status==='running');
    if(running.length>=MAX_PARALLEL) break;
    if(job.status!=='queued'||running.some(j=>j.group===job.group)) continue;
    launchJob(job);
  }
}
function recordQuota(job){
  const w=METRICS.workers[job.command]||(METRICS.workers[job.command]={jobs:0,ok:0,fail:0,totalMs:0,lastAt:null,tokens:0});
  w.jobs++; if(job.code===0&&job.status==='done')w.ok++;else w.fail++;
  if(job.usageTokens) w.tokens=(w.tokens||0)+job.usageTokens;
  w.totalMs+=Math.max(0,(job.finishedAt||Date.now())-(job.startedAt||Date.now())); w.lastAt=new Date().toISOString();
  emitEvent('quota.updated',{jobId:job.id,command:job.command,worker:{...w},usageTokens:job.usageTokens||null});
}
function createJob(root, exe, argv, args, cwdAbs, verify) {
  const id = 'job-'+Date.now().toString(36)+'-'+(++jobSeq);
  const job = { id, status:'queued', root:root.name, command:exe, args, argv, cwd:cwdAbs||root.real,
    group:cwdAbs||root.real, verify:verify||null, verifyResult:null, danger:null,
    code:null, stdoutChunks:[], stderrChunks:[], stdoutBytes:0, stderrBytes:0, error:null, child:null,
    session:null, sessionId:null, sessionTurns:0, usageTokens:null, autoVerify:true, gitBefore:null,
    startedAt:null, finishedAt:null, queuedAt:Date.now(), listeners:new Set() };
  JOBS.set(id,job); pruneJobs(); return job;
}
function launchJob(job) {
  const root={name:job.root}; const exe=job.command; const argv=job.argv; const args=job.args; const id=job.id;
  job.status='running'; job.startedAt=Date.now();
  job.gitBefore = gitSnapshot(job.cwd);
  emitEvent('job.running',{jobId:job.id,command:exe,root:job.root,cwd:job.cwd});
  let child;
  try {
    child = spawn(argv[0], [...argv.slice(1), ...args], { cwd: job.cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    job.status = 'error'; job.error = String(e.message).slice(0, 500); job.finishedAt = Date.now();
    audit({ op: 'exec', root: root.name, command: exe, job: id, ok: false, reason: 'spawn failed' }); job.finishedAt=Date.now(); emitEvent('job.error',{jobId:id,command:exe,error:job.error}); recordQuota(job); pumpQueue(); return job;
  }
  job.child = child;
  const CAP = cfg.execOutputCapBytes || 2 * 1024 * 1024;
  const append = (key, chunk) => {
    job[key + 'Bytes'] += chunk.length;
    const kept = job[key + 'Chunks'].reduce((n, b) => n + b.length, 0);
    if (kept < CAP) job[key + 'Chunks'].push(chunk.subarray(0, CAP - kept));
    // drop oldest chunks beyond cap so tail stays fresh on long jobs
    let total = job[key + 'Chunks'].reduce((n, b) => n + b.length, 0);
    while (total > CAP && job[key + 'Chunks'].length > 1) total -= job[key + 'Chunks'].shift().length;
  };
  const emit = (key, c) => { append(key, c); for (const fn of job.listeners) { try { fn(key, c); } catch (_) {} } };
  child.stdout.on('data', (c) => emit('stdout', c));
  child.stderr.on('data', (c) => emit('stderr', c));
  const timer = setTimeout(() => {
    job.error = `timed out after ${EXEC_TIMEOUT_MS}ms`;
    try { child.kill(); } catch (_) {}
  }, EXEC_TIMEOUT_MS);
  child.on('error', (e) => {
    clearTimeout(timer);
    job.status = 'error'; job.error = String(e.message).slice(0, 500); job.finishedAt = Date.now();
    audit({ op: 'exec', root: root.name, command: exe, job: id, ok: false, reason: 'spawn error' });
  });
  child.on('close', (code) => {
    clearTimeout(timer);
    if (job.status === 'running') {
      job.status = 'done'; job.code = typeof code === 'number' ? code : 0; job.finishedAt = Date.now();
    }
    audit({ op: 'exec', root: root.name, command: exe, job: id, ok: job.code === 0, code: job.code });
    // Session id + usage capture from worker output (stored on the job so the
    // next dispatch can resume by explicit id).
    try {
      const text = Buffer.concat(job.stdoutChunks).toString('utf8') + '\n' + Buffer.concat(job.stderrChunks).toString('utf8');
      const exeBase = path.basename(exe).toLowerCase().replace(/\.exe$/, '');
      job.sessionId = parseSessionId(exeBase, text) || (job.session && job.session.id) || null;
      job.sessionTurns = ((job.session && job.session.turns) || 0) + 1;
      job.usageTokens = parseUsage(exeBase, text);
    } catch (_) {}
    emitEvent(job.status==='done'?'job.done':'job.'+job.status,{jobId:id,command:exe,root:root.name,code:job.code,sessionId:job.sessionId,sessionTurns:job.sessionTurns,usageTokens:job.usageTokens});
    recordQuota(job);
    runAutoVerify(job).catch((e)=>{ job.verifyResult={ok:false,verdict:'fail',reasons:['verify crashed: '+String(e.message).slice(0,200)],at:new Date().toISOString()}; emitEvent('verify.done',{jobId:id,verdict:'fail',ok:false,reasons:job.verifyResult.reasons}); });
    pumpQueue();
    for (const fn of job.listeners) { try { fn('end', null); } catch (_) {} }
  });
  return job;
}

function jobTail(job, key, tailChars) {
  const text = Buffer.concat(job[key + 'Chunks']).toString('utf8');
  if (tailChars > 0 && text.length > tailChars) return { text: text.slice(-tailChars), truncated: true };
  return { text, truncated: job[key + 'Bytes'] > Buffer.byteLength(text) };
}
function handleExecStatus(req, res, url) {
  const id = url.searchParams.get('job') || '';
  const job = JOBS.get(id);
  if (!job) return send(res, 404, { error: 'unknown job' });
  // Default tail keeps poll responses small; tail=0 asks for everything kept.
  const raw = url.searchParams.get('tail');
  const tail = raw === null ? 12000 : Math.min(Math.max(parseInt(raw, 10) || 0, 0), 500000);
  const out = jobTail(job, 'stdout', tail);
  const err = jobTail(job, 'stderr', tail);
  return send(res, 200, {
    ok: job.status === 'done' ? job.code === 0 : job.status !== 'error',
    jobId: job.id, status: job.status, code: job.code,
    stdout: out.text, stderr: err.text, error: job.error,
    stdoutBytes: job.stdoutBytes, stderrBytes: job.stderrBytes,
    stdoutTruncated: out.truncated, stderrTruncated: err.truncated,
    startedAt: job.startedAt, finishedAt: job.finishedAt, queuedAt: job.queuedAt, cwd: job.cwd, danger: job.danger, verifyResult: job.verifyResult, queuePosition: queuePosition(job),
    sessionId: job.sessionId, sessionTurns: job.sessionTurns, session: job.session, usageTokens: job.usageTokens,
  });
}
function handleExecList(req, res) {
  const jobs = [...JOBS.values()].map((j) => ({
    jobId: j.id, status: j.status, command: j.command, root: j.root,
    code: j.code, startedAt: j.startedAt, finishedAt: j.finishedAt, queuedAt:j.queuedAt, cwd:j.cwd, danger:j.danger,
    sessionId:j.sessionId, sessionTurns:j.sessionTurns, verdict:j.verifyResult?j.verifyResult.verdict:null,
    stdoutBytes: j.stdoutBytes, stderrBytes: j.stderrBytes,
  }));
  return send(res, 200, { ok: true, jobs });
}
async function handleExecCancel(req, res) {
  let body;
  try { body = JSON.parse((await readBody(req)).toString('utf8')); }
  catch (_) { return send(res, 400, { error: 'invalid JSON body' }); }
  const job = JOBS.get(String(body.job || ''));
  if (!job) return send(res, 404, { error: 'unknown job' });
  if (!['running','queued','awaiting-approval'].includes(job.status)) return send(res, 200, { ok: true, jobId: job.id, status: job.status, alreadyFinished: true });
  job.status = 'cancelled'; job.finishedAt = Date.now();
  try { if (job.child) job.child.kill(); } catch (_) {} pumpQueue();
  audit({ op: 'exec-cancel', job: job.id, ok: true }); emitEvent('job.cancelled',{jobId:job.id,command:job.command});
  return send(res, 200, { ok: true, jobId: job.id, status: job.status });
}

function handleExecStream(req, res, url) {
  const id = url.searchParams.get('job') || '';
  const job = JOBS.get(id);
  if (!job) return send(res, 404, { error: 'unknown job' });
  res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
  const write = (event, data) => { if (!res.destroyed && !res.writableEnded) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); };
  // Replay what is already buffered, then stream live chunks.
  write('stdout', { text: Buffer.concat(job.stdoutChunks).toString('utf8') });
  write('stderr', { text: Buffer.concat(job.stderrChunks).toString('utf8') });
  if (!['running','queued','awaiting-approval'].includes(job.status)) { write('end', { status: job.status, code: job.code }); return res.end(); }
  const listener = (key, chunk) => {
    if (key === 'end') { write('end', { status: job.status, code: job.code }); cleanup(); res.end(); }
    else write(key, { text: chunk.toString('utf8') });
  };
  const ping = setInterval(() => write('ping', { t: Date.now() }), 15000);
  const cleanup = () => { clearInterval(ping); job.listeners.delete(listener); };
  job.listeners.add(listener);
  req.on('close', cleanup);
}

// ---------- v0.6: auto-verify (diff summary + test probe + verdict) ----------
function gitArgv() { return EXEC_COMMANDS.get('git') || ['git']; }
function runFixed(argv, args, cwd, timeoutMs) {
  return new Promise((resolve) => {
    let out = '', err = '', done = false;
    let c;
    try { c = spawn(argv[0], [...argv.slice(1), ...args], { cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (e) { return resolve({ code: -1, stdout: '', stderr: String(e.message) }); }
    const cap = (s) => (s.length > 200000 ? s.slice(-200000) : s);
    c.stdout.on('data', (d) => { out = cap(out + d); });
    c.stderr.on('data', (d) => { err = cap(err + d); });
    const t = setTimeout(() => { try { c.kill(); } catch (_) {} }, timeoutMs || 60000);
    c.on('error', (e) => { if (!done) { done = true; clearTimeout(t); resolve({ code: -1, stdout: out, stderr: err + e.message }); } });
    c.on('close', (code) => { if (!done) { done = true; clearTimeout(t); resolve({ code: typeof code === 'number' ? code : -1, stdout: out, stderr: err }); } });
  });
}
function gitSnapshot(cwd) {
  // Synchronous, short, read-only: baseline so the diff summary attributes
  // only what this job changed, not pre-existing dirt.
  try {
    const argv = gitArgv();
    const st = spawnSync(argv[0], [...argv.slice(1), 'status', '--porcelain'], { cwd, timeout: 5000, encoding: 'utf8', windowsHide: true });
    if (st.status !== 0) return null;
    const ns = spawnSync(argv[0], [...argv.slice(1), 'diff', '--numstat', 'HEAD'], { cwd, timeout: 5000, encoding: 'utf8', windowsHide: true });
    const files = {};
    for (const line of String(st.stdout || '').split('\n')) {
      if (line.length > 3) files[line.slice(3).trim()] = line.slice(0, 2);
    }
    const numstat = {};
    for (const line of String(ns.stdout || '').split('\n')) {
      const m = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
      if (m) numstat[m[3]] = { ins: m[1] === '-' ? null : +m[1], del: m[2] === '-' ? null : +m[2] };
    }
    return { files, numstat };
  } catch (_) { return null; }
}
function diffSummary(before, after) {
  if (!after) return null;
  const changed = [];
  const names = new Set([...Object.keys(after.files), ...Object.keys(before ? before.files : {})]);
  for (const name of names) {
    const b = before ? before.files[name] : undefined;
    const a = after.files[name];
    const bn = before ? before.numstat[name] : undefined;
    const an = after.numstat[name];
    if (b === a && JSON.stringify(bn) === JSON.stringify(an)) continue;
    changed.push({ file: name, status: a || 'clean-now', insertions: an ? an.ins : null, deletions: an ? an.del : null });
  }
  changed.sort((x, y) => x.file.localeCompare(y.file));
  return {
    changedFiles: changed.slice(0, 100), changedCount: changed.length,
    insertions: changed.reduce((n, c) => n + (c.insertions || 0), 0),
    deletions: changed.reduce((n, c) => n + (c.deletions || 0), 0),
    preExistingDirty: before ? Object.keys(before.files).length : 0,
  };
}
function detectTest(cwd) {
  try {
    const pkgPath = path.join(cwd, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const t = pkg.scripts && pkg.scripts.test;
      if (t && !/no test specified/i.test(t)) return { kind: 'npm-test', script: String(t).slice(0, 200) };
    }
  } catch (_) {}
  for (const d of ['tests', 'test']) {
    try {
      const dir = path.join(cwd, d);
      if (fs.statSync(dir).isDirectory()) {
        const files = fs.readdirSync(dir).filter((f) => /\.(test|spec)\.(js|mjs|cjs)$/.test(f));
        if (files.length) return { kind: 'node-test', dir: d, files: files.slice(0, 20) };
        const py = fs.readdirSync(dir).filter((f) => /^test_.*\.py$/.test(f));
        if (py.length) return { kind: 'pytest', dir: d, files: py.slice(0, 20) };
      }
    } catch (_) {}
  }
  return null;
}
async function runAutoVerify(job) {
  const explicit = job.verify || VERIFY_CFG;
  if (!AUTO_VERIFY && !explicit) return;
  if (job.autoVerify === false && !explicit) return;
  const exeBase = path.basename(job.command).toLowerCase().replace(/\.exe$/, '');
  const reasons = [];
  if (job.status !== 'done' || job.code !== 0) reasons.push(`job ${job.status} code=${job.code}`);
  // 1) git diff summary vs pre-job snapshot
  const after = gitSnapshot(job.cwd);
  const diff = diffSummary(job.gitBefore, after);
  // 2) explicit verify command (v0.5 behavior, kept)
  let explicitResult = null;
  if (explicit && explicit.command) {
    const base = path.basename(String(explicit.command)).toLowerCase().replace(/\.exe$/, '');
    const plugin = PLUGINS.get(base);
    const argv = EXEC_COMMANDS.get(base) || (plugin ? plugin.command : null) || (EXEC_ALLOWLIST.has(base) ? [String(explicit.command)] : null);
    if (!argv) { explicitResult = { ok: false, error: 'verify command not allowlisted' }; reasons.push('explicit verify not allowlisted'); }
    else {
      const r = await runFixed(argv, Array.isArray(explicit.args) ? explicit.args.map(String) : [], job.cwd, cfg.verifyTimeoutMs || 120000);
      explicitResult = { ok: r.code === 0, code: r.code, output: (r.stdout + r.stderr).slice(-4000) };
      if (r.code !== 0) reasons.push(`explicit verify failed code=${r.code}`);
    }
  }
  // 3) auto-detected tests, worker jobs only (a git-status job must not run suites)
  let test = null;
  if (!explicit && (VERIFY_WORKERS.has(exeBase) || PLUGINS.has(exeBase))) {
    const det = detectTest(job.cwd);
    if (det) {
      let r;
      if (det.kind === 'npm-test') {
        // Fixed command string; the script itself comes from package.json.
        r = process.platform === 'win32'
          ? await runFixed(['cmd.exe'], ['/d', '/s', '/c', 'npm test --silent'], job.cwd, cfg.verifyTimeoutMs || 180000)
          : await runFixed(['npm'], ['test', '--silent'], job.cwd, cfg.verifyTimeoutMs || 180000);
      } else if (det.kind === 'node-test') {
        r = await runFixed([process.execPath], ['--test', det.dir], job.cwd, cfg.verifyTimeoutMs || 180000);
      } else {
        r = await runFixed([process.platform === 'win32' ? 'python' : 'python3'], ['-m', 'pytest', '-q', det.dir], job.cwd, cfg.verifyTimeoutMs || 180000);
      }
      const out = (r.stdout + '\n' + r.stderr);
      test = { detected: det, ok: r.code === 0, code: r.code, outputTail: out.slice(-4000) };
      if (r.code !== 0) {
        const failLines = out.split('\n').filter((l) => /fail|error|✗|not ok/i.test(l)).slice(0, 10);
        reasons.push(`tests failed (${det.kind}) code=${r.code}` + (failLines.length ? ': ' + failLines.join(' | ').slice(0, 500) : ''));
      }
    }
  }
  const ok = reasons.length === 0;
  job.verifyResult = {
    ok, verdict: ok ? 'pass' : 'fail', reasons,
    diff, test, explicitVerify: explicitResult,
    // backward-compat fields
    code: explicitResult ? explicitResult.code : (test ? test.code : job.code),
    output: explicitResult ? explicitResult.output : (test ? test.outputTail : ''),
    at: new Date().toISOString(),
  };
  audit({ op: 'verify', job: job.id, ok, verdict: job.verifyResult.verdict });
  emitEvent('verify.done', {
    jobId: job.id, command: job.command, verdict: job.verifyResult.verdict, ok,
    reasons, changedCount: diff ? diff.changedCount : null,
    changedFiles: diff ? diff.changedFiles.slice(0, 20).map((c) => c.file) : null,
    testKind: test ? test.detected.kind : null,
  });
}
async function handleApprove(req,res){
  let body; try{body=JSON.parse((await readBody(req)).toString('utf8'));}catch(_){return send(res,400,{error:'invalid JSON'});}
  const job=JOBS.get(String(body.job||'')); if(!job) return send(res,404,{error:'unknown job'});
  if(job.status!=='awaiting-approval') return send(res,200,{ok:true,jobId:job.id,status:job.status});
  if(body.approve===false){ job.status='cancelled'; job.finishedAt=Date.now(); audit({op:'exec-rejected',job:job.id}); emitEvent('job.rejected',{jobId:job.id,command:job.command}); return send(res,200,{ok:true,jobId:job.id,status:job.status}); }
  job.status='queued'; audit({op:'exec-approved',job:job.id}); emitEvent('job.approved',{jobId:job.id,command:job.command}); emitEvent('job.queued',{jobId:job.id,command:job.command,root:job.root}); pumpQueue();
  return send(res,200,{ok:true,jobId:job.id,status:job.status});
}
function certDaysLeft(){
  try{ if(!(cfg.tls&&cfg.tls.cert)) return null;
    const pem=fs.readFileSync(path.resolve(path.dirname(configPath),cfg.tls.cert),'utf8');
    const cert=new crypto.X509Certificate(pem);
    return Math.floor((new Date(cert.validTo)-Date.now())/86400000);
  }catch(_){ return null; }
}
function statusObj(){
  const jobs=[...JOBS.values()];
  return {ok:true,service:'junolink',version:VERSION,uptimeSec:Math.round((Date.now()-STARTED_AT)/1000),
    roots:[...ROOTS.values()].map(r=>({name:r.name,write:r.write})),execEnabled:ALLOW_EXEC,
    runningJobs:jobs.filter(j=>j.status==='running').length,queuedJobs:jobs.filter(j=>j.status==='queued').length,
    awaitingApproval:jobs.filter(j=>j.status==='awaiting-approval').length,
    certDaysLeft:certDaysLeft(),memoryMB:Math.round(process.memoryUsage().rss/1048576),
    readonlyEnabled:!!(cfg.readonlyToken&&cfg.readonlyToken.length>=16),eventSeq,plugins:[...PLUGINS.keys()],
    sessionMaxTurns:SESSION_MAX_TURNS,autoVerify:AUTO_VERIFY,
    metrics:METRICS,configReloadedAt:CONFIG_RELOADED_AT,configReloadNote:CONFIG_RELOAD_NOTE};
}
function handleDashboard(req,res){
  // Responsive read-only status page for phones. Open with the READONLY token:
  //   /dashboard?token=<readonlyToken>
  // The page strips the token from the URL immediately (history hygiene) and
  // uses it only as an Authorization header for GET /status and /events.
  // Phone must be on the tailnet (Tailscale app) to reach this at all.
  const html = `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>JunoLink v${VERSION}</title>
<style>
:root{color-scheme:light dark}*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:16px;background:Canvas;color:CanvasText}
h1{font-size:20px;margin:0 0 4px}.sub{opacity:.65;font-size:13px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}
.card{border:1px solid color-mix(in srgb,CanvasText 18%,transparent);border-radius:12px;padding:12px}
.card .k{font-size:12px;opacity:.65}.card .v{font-size:22px;font-weight:600;margin-top:2px}
.warn{color:#d97706}.bad{color:#dc2626}.ok{color:#16a34a}
h2{font-size:15px;margin:20px 0 8px}table{width:100%;border-collapse:collapse;font-size:13px}
td,th{text-align:left;padding:6px 4px;border-bottom:1px solid color-mix(in srgb,CanvasText 12%,transparent);word-break:break-all}
.ev{font-size:12px;opacity:.85;padding:4px 0;border-bottom:1px solid color-mix(in srgb,CanvasText 8%,transparent);word-break:break-all}
</style></head><body>
<h1>JunoLink v${VERSION}</h1><div class="sub" id="sub">loading…</div>
<div class="grid" id="cards"></div>
<h2>Workers / quota</h2><div id="quota">—</div>
<h2>Recent events</h2><div id="events">—</div>
<script>
const q=new URLSearchParams(location.search);
let tok=q.get('token')||sessionStorage.getItem('jl-token')||'';
if(q.get('token')){sessionStorage.setItem('jl-token',tok);history.replaceState(null,'',location.pathname);}
if(!tok){tok=prompt('JunoLink readonly token')||'';sessionStorage.setItem('jl-token',tok);}
const H={Authorization:'Bearer '+tok};
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function fmtUp(s){const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return (d?d+'d ':'')+h+'h '+m+'m';}
async function refresh(){
  try{
    const st=await (await fetch('/status',{headers:H})).json();
    document.getElementById('sub').textContent='updated '+new Date().toLocaleTimeString()+' · roots: '+st.roots.map(r=>r.name+(r.write?'(rw)':'(ro)')).join(', ');
    const cert=st.certDaysLeft;
    const cards=[
      ['Uptime',fmtUp(st.uptimeSec),''],
      ['Running',st.runningJobs,''],['Queued',st.queuedJobs,''],
      ['Awaiting approval',st.awaitingApproval,st.awaitingApproval?'warn':''],
      ['Cert days left',cert==null?'n/a':cert,cert!=null&&cert<=14?'bad':'ok'],
      ['Memory MB',st.memoryMB,''],['Event seq',st.eventSeq,''],
      ['Readonly token',st.readonlyEnabled?'on':'OFF',st.readonlyEnabled?'ok':'warn'],
    ];
    document.getElementById('cards').innerHTML=cards.map(c=>'<div class="card"><div class="k">'+esc(c[0])+'</div><div class="v '+c[2]+'">'+esc(c[1])+'</div></div>').join('');
    const w=(st.metrics&&st.metrics.workers)||{};
    const rows=Object.entries(w).map(([k,v])=>'<tr><td>'+esc(k)+'</td><td>'+v.jobs+' jobs</td><td>'+v.ok+' ok / '+v.fail+' fail</td><td>'+(v.tokens||0)+' tok</td></tr>').join('');
    document.getElementById('quota').innerHTML=rows?'<table>'+rows+'</table>':'no worker jobs yet';
    const ev=await (await fetch('/events?since='+Math.max(0,(st.eventSeq||0)-30),{headers:H})).json();
    document.getElementById('events').innerHTML=(ev.events||[]).slice().reverse().map(e=>'<div class="ev">#'+e.seq+' '+esc(e.t.slice(11,19))+' <b>'+esc(e.type)+'</b> '+esc(e.jobId||e.path||e.command||'')+(e.verdict?' verdict='+esc(e.verdict):'')+'</div>').join('')||'none';
  }catch(e){document.getElementById('sub').textContent='fetch failed: '+e.message+' (check token / tailnet)';}
}
refresh();setInterval(refresh,10000);
</script></body></html>`;
  res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'}); res.end(html);
}
function handleWatch(req,res,url){
  const root=ROOTS.get(url.searchParams.get('root')); if(!root) return send(res,404,{error:'unknown root'});
  const rel=url.searchParams.get('path')||'/'; const abs=resolveInRoot(root,rel);
  if(!abs) return send(res,403,{error:'path outside authorized root'});
  res.writeHead(200,{'Content-Type':'text/event-stream; charset=utf-8','Cache-Control':'no-cache',Connection:'keep-alive'});
  const write=(ev,data)=>{if(!res.destroyed&&!res.writableEnded)res.write('event: '+ev+'\ndata: '+JSON.stringify(data)+'\n\n');};
  write('ready',{root:root.name,path:rel});
  let timer=null,last=null,watcher;
  try{ watcher=fs.watch(abs,{recursive:true},(ev,fn)=>{ const key=ev+':'+fn; if(key===last)return; last=key;
    clearTimeout(timer); timer=setTimeout(()=>write('change',{event:ev,path:String(fn||'').split(path.sep).join('/'),t:Date.now()}),150); }); }
  catch(e){ write('error',{error:String(e.message).slice(0,300)}); return res.end(); }
  const ping=setInterval(()=>write('ping',{t:Date.now()}),15000);
  req.on('close',()=>{clearInterval(ping);clearTimeout(timer);try{watcher.close();}catch(_){}});
  audit({op:'watch',root:root.name,path:rel,ok:true});
}
async function handleStat(res,root,rel){
  const abs=resolveInRoot(root,rel); if(!abs) return send(res,403,{error:'path outside authorized root'});
  try{ const st=await fs.promises.stat(abs);
    let sha=null; if(st.isFile()&&st.size<=64*1024*1024){ sha=crypto.createHash('sha256').update(await fs.promises.readFile(abs)).digest('hex'); }
    return send(res,200,{ok:true,root:root.name,path:rel,size:st.size,mtime:st.mtime.toISOString(),isFile:st.isFile(),sha256:sha});
  }catch(_){ return send(res,404,{error:'not found'}); }
}
function runPowerShell(script,env,timeoutMs){
  return new Promise((resolve)=>{
    if(process.platform!=='win32') return resolve({ok:false,error:'windows only'});
    const c=spawn('powershell.exe',['-NoProfile','-ExecutionPolicy','Bypass','-Command',script],{windowsHide:true,env:{...process.env,...env},stdio:['ignore','pipe','pipe']});
    let out='',err=''; c.stdout.on('data',d=>out+=d); c.stderr.on('data',d=>err+=d);
    const t=setTimeout(()=>{try{c.kill();}catch(_){}},timeoutMs||30000);
    c.on('close',code=>{clearTimeout(t);resolve({ok:code===0,code,stdout:out.slice(-2000),stderr:err.slice(-2000)});});
    c.on('error',e=>resolve({ok:false,error:String(e.message).slice(0,300)}));
  });
}
async function handleScreenshot(req,res){
  const out=path.join(path.dirname(configPath),'junolink-screenshot.png');
  const script="Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[System.Windows.Forms.SystemInformation]::VirtualScreen; $bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; $g=[System.Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.X,$b.Y,0,0,$bmp.Size); $bmp.Save($env:JL_SHOT,[System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()";
  const r=await runPowerShell(script,{JL_SHOT:out},30000);
  if(!r.ok) return send(res,500,{error:'screenshot failed',detail:r});
  try{ const buf=await fs.promises.readFile(out); audit({op:'screenshot',bytes:buf.length,ok:true});
    return send(res,200,{ok:true,format:'png',bytes:buf.length,content:buf.toString('base64')});
  }catch(e){ return send(res,500,{error:String(e.message).slice(0,300)}); }
}
async function handleNotify(req,res){
  let body; try{body=JSON.parse((await readBody(req)).toString('utf8'));}catch(_){return send(res,400,{error:'invalid JSON'});}
  const title=String(body.title||'JunoLink').slice(0,80), message=String(body.message||'').slice(0,300);
  const script="Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Information; $n.Visible=$true; $n.ShowBalloonTip(8000,$env:JL_TITLE,$env:JL_MSG,[System.Windows.Forms.ToolTipIcon]::Info); Start-Sleep -Seconds 9; $n.Dispose()";
  const r=await runPowerShell(script,{JL_TITLE:title,JL_MSG:message},20000);
  audit({op:'notify',ok:r.ok});
  return send(res,r.ok?200:500,{ok:r.ok,detail:r.ok?undefined:r});
}
function pruneBackups(){
  try{ const dir=path.dirname(configPath); const keep=cfg.backupKeep||5;
    const files=fs.readdirSync(dir).filter(f=>/^junolink\.js\.bak/.test(f)).map(f=>({f,t:fs.statSync(path.join(dir,f)).mtimeMs})).sort((a,b)=>b.t-a.t);
    for(const x of files.slice(keep)){ try{fs.unlinkSync(path.join(dir,x.f));}catch(_){} }
    return files.length;
  }catch(_){ return 0; }
}
function reloadConfig(){
  try{ const next=JSON.parse(fs.readFileSync(configPath,'utf8'));
    EXEC_TIMEOUT_MS=next.execTimeoutMs||EXEC_TIMEOUT_MS;
    MAX_PARALLEL=next.maxParallelJobs||MAX_PARALLEL;
    DANGEROUS_APPROVAL=next.dangerousApproval!==false;
    ALLOWED_SOURCES=Array.isArray(next.allowedSources)?next.allowedSources:null;
    VERIFY_CFG=next.verifyCommand||null;
    if(next.sessionMaxTurns) SESSION_MAX_TURNS=next.sessionMaxTurns;
    if(next.eventKeep) EVENT_KEEP=next.eventKeep;
    AUTO_VERIFY=next.autoVerify!==false;
    if(Array.isArray(next.verifyWorkers)) VERIFY_WORKERS=new Set(next.verifyWorkers.map(x=>String(x).toLowerCase()));
    if(next.certWarnDays!=null) CERT_WARN_DAYS=next.certWarnDays;
    loadPlugins();
    if(Array.isArray(next.execAllowlist)) EXEC_ALLOWLIST=new Set(next.execAllowlist.map(s=>String(s).toLowerCase()));
    cfg={...cfg,...next,token:cfg.token,port:cfg.port,tls:cfg.tls,roots:cfg.roots};
    CONFIG_RELOADED_AT=new Date().toISOString(); audit({op:'config-reload',ok:true}); pumpQueue();
  }catch(e){ audit({op:'config-reload',ok:false,reason:String(e.message).slice(0,200)}); }
}

// ---------- server ----------
async function handler(req, res) {
  res.on('error', () => {});
  try {
    const url = new URL(req.url, 'http://localhost');
    const role=tokenRole(req,url);
    if (!role) { METRICS.authFailures++; audit({ op: 'auth', ok: false, from: req.socket.remoteAddress }); return send(res, 401, { error: 'unauthorized' }); }
    const src=String(req.socket.remoteAddress||'').replace(/^::ffff:/,'');
    METRICS.sources[src]=(METRICS.sources[src]||0)+1;
    if (ALLOWED_SOURCES && !ALLOWED_SOURCES.includes(src)) { audit({op:'auth',ok:false,reason:'source not allowed',from:src}); return send(res,403,{error:'source not allowed'}); }
    if (role==='readonly' && req.method!=='GET') return send(res,403,{error:'readonly token'});
    metric(url.pathname);

    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, {
        ok: true, service: 'junolink', version: VERSION,
        roots: [...ROOTS.values()].map((r) => ({ name: r.name, write: r.write })),
        execEnabled: ALLOW_EXEC, uptimeSec: Math.round((Date.now() - STARTED_AT) / 1000),
        runningJobs: [...JOBS.values()].filter((j) => j.status === 'running').length,
      });
    }
    if (req.method === 'GET' && url.pathname === '/list') {
      const root = ROOTS.get(url.searchParams.get('root'));
      if (!root) return send(res, 404, { error: 'unknown root' });
      return handleList(res, root, url.searchParams.get('path') || '/', url);
    }
    if (req.method === 'GET' && url.pathname === '/read') {
      const root = ROOTS.get(url.searchParams.get('root'));
      if (!root) return send(res, 404, { error: 'unknown root' });
      return handleRead(res, root, url.searchParams.get('path') || '', url);
    }
    if (req.method === 'GET' && url.pathname === '/search') {
      const root = ROOTS.get(url.searchParams.get('root'));
      if (!root) return send(res, 404, { error: 'unknown root' });
      return handleSearch(res, root, url.searchParams.get('path') || '/', url.searchParams.get('q') || '');
    }
    if (req.method === 'POST' && url.pathname === '/write') return handleWrite(req, res);
    if (req.method === 'POST' && url.pathname === '/exec') return handleExec(req, res);
    if (req.method === 'GET' && url.pathname === '/exec/status') return handleExecStatus(req, res, url);
    if (req.method === 'GET' && url.pathname === '/exec/list') return handleExecList(req, res);
    if (req.method === 'GET' && url.pathname === '/exec/stream') return handleExecStream(req, res, url);
    if (req.method === 'POST' && url.pathname === '/exec/cancel') return handleExecCancel(req, res);
    if (req.method === 'GET' && url.pathname === '/status') return send(res,200,statusObj());
    if (req.method === 'GET' && url.pathname === '/dashboard') return handleDashboard(req,res);
    if (req.method === 'GET' && url.pathname === '/watch') return handleWatch(req,res,url);
    if (req.method === 'GET' && url.pathname === '/stat') { const root=ROOTS.get(url.searchParams.get('root')); if(!root) return send(res,404,{error:'unknown root'}); return handleStat(res,root,url.searchParams.get('path')||''); }
    if (req.method === 'GET' && url.pathname === '/quota') return send(res,200,{ok:true,workers:METRICS.workers});
    if (req.method === 'GET' && url.pathname === '/events') return handleEvents(req,res,url);
    if (req.method === 'GET' && url.pathname === '/plugins') return send(res,200,{ok:true,plugins:[...PLUGINS.values()].map(p=>({name:p.name,description:p.description||null,session:!!(p.session&&p.session.resumeArgs),usage:!!p.usagePattern}))});
    if (req.method === 'POST' && url.pathname === '/exec/approve') return handleApprove(req,res);
    if (req.method === 'POST' && url.pathname === '/screenshot') return handleScreenshot(req,res);
    if (req.method === 'POST' && url.pathname === '/notify') return handleNotify(req,res);
    if (req.method === 'GET' && url.pathname === '/metrics') {
      return send(res, 200, { ok: true, version: VERSION, uptimeSec: Math.round((Date.now() - STARTED_AT) / 1000),
        ...METRICS, jobs: JOBS.size,
        runningJobs: [...JOBS.values()].filter((j) => j.status === 'running').length,
        memoryMB: Math.round(process.memoryUsage().rss / 1048576) });
    }
    return send(res, 404, { error: 'unknown endpoint' });
  } catch (e) {
    METRICS.errors++; audit({ op: 'error', message: String(e && e.message).slice(0, 300) });
    return send(res, 500, { error: 'internal error' });
  }
}

// Keep the bridge alive through stray async faults (e.g. a client vanishing
// mid-response): log loudly, never exit on them.
process.on('uncaughtException', (e) => {
  console.error('[junolink] uncaughtException (kept alive):', e && e.message);
  try { audit({ op: 'error', message: 'uncaught: ' + String(e && e.message).slice(0, 300) }); } catch (_) {}
});
process.on('unhandledRejection', (e) => {
  console.error('[junolink] unhandledRejection (kept alive):', e && e.message);
  try { audit({ op: 'error', message: 'unhandledRejection: ' + String(e && e.message).slice(0, 300) }); } catch (_) {}
});

let server;
let scheme = 'http';
if (cfg.tls && cfg.tls.cert && cfg.tls.key) {
  const certPath = path.resolve(path.dirname(configPath), cfg.tls.cert);
  const keyPath = path.resolve(path.dirname(configPath), cfg.tls.key);
  try {
    server = https.createServer(
      { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) },
      handler
    );
    scheme = 'https';
  } catch (e) {
    console.error(`[junolink] cannot load TLS cert/key: ${e.message}`);
    console.error('[junolink] check tls.cert and tls.key in the config, or remove tls to serve plain HTTP.');
    process.exit(1);
  }
} else {
  server = http.createServer(handler);
}

function findTailscaleAddress() {
  const ifaces = os.networkInterfaces();
  for (const list of Object.values(ifaces)) {
    for (const a of list || []) {
      // Node may report family as 'IPv4' or 4 depending on version.
      const family = a.family;
      if ((family === 'IPv4' || family === 4) && !a.internal) {
        const [o1, o2] = a.address.split('.').map(Number);
        if (o1 === 100 && o2 >= 64 && o2 <= 127) return a.address;
      }
    }
  }
  return null;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function resolveBindAddress() {
  let bind = cfg.bind || 'tailscale';
  if (bind !== 'tailscale') return { bind, wantTailscale: false, fallback: false };

  let ts = findTailscaleAddress();
  if (ts) return { bind: ts, wantTailscale: true, fallback: false };

  const maxWaitMs = Number(cfg.tailscaleWaitMs) > 0 ? Number(cfg.tailscaleWaitMs) : 90000;
  const intervalMs = 2000;
  console.error('[junolink] Tailscale address not ready; waiting up to ' + Math.round(maxWaitMs / 1000) + 's...');
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    await sleep(intervalMs);
    ts = findTailscaleAddress();
    if (ts) {
      console.error('[junolink] Tailscale address appeared: ' + ts);
      return { bind: ts, wantTailscale: true, fallback: false };
    }
  }

  console.error('[junolink] WARNING: no Tailscale address found; binding to 127.0.0.1 only.');
  console.error('[junolink] Will keep watching and rebind when Tailscale comes up.');
  return { bind: '127.0.0.1', wantTailscale: true, fallback: true };
}

function listenOn(bind, opts) {
  const isRebind = opts && opts.rebind;
  server.listen(PORT, bind, () => {
    console.log('[junolink] v' + VERSION + ' listening on ' + scheme + '://' + bind + ':' + PORT);
    console.log('[junolink] roots: ' + [...ROOTS.values()].map((r) => r.name + ' -> ' + r.real + ' (' + (r.write ? 'read/write' : 'read-only') + ')').join('; '));
    console.log('[junolink] exec: ' + (ALLOW_EXEC ? 'ENABLED, allowlist: ' + [...EXEC_ALLOWLIST].join(', ') : 'disabled'));
    audit({ op: isRebind ? 'rebind' : 'start', bind, port: PORT });
  });
}

function watchAndRebindFromLocalhost() {
  const intervalMs = Number(cfg.tailscaleRetryMs) > 0 ? Number(cfg.tailscaleRetryMs) : 10000;
  const timer = setInterval(() => {
    const ts = findTailscaleAddress();
    if (!ts) return;
    clearInterval(timer);
    console.error('[junolink] Tailscale address ' + ts + ' available; rebinding from 127.0.0.1...');
    server.close((err) => {
      if (err) {
        console.error('[junolink] rebind close failed: ' + err.message);
        return;
      }
      listenOn(ts, { rebind: true });
    });
  }, intervalMs);
  if (typeof timer.unref === 'function') timer.unref();
}

server.headersTimeout = 15000;
server.requestTimeout = 120000;
server.keepAliveTimeout = 5000;
server.maxConnections = cfg.maxConnections || 64;
server.on('error', (e) => console.error('[junolink] server error:', e.message));
pruneBackups();
try{ let _ct=null; fs.watch(configPath,()=>{clearTimeout(_ct);_ct=setTimeout(reloadConfig,500);}); }catch(_){}
// v0.6: global file-change events per root (coalesced, skip-dirs honored) and
// certificate-expiry warnings into the event bus.
function startEventWatchers() {
  if (!EVENT_WATCH) return;
  for (const root of ROOTS.values()) {
    const pending = new Map();
    let timer = null;
    const flush = () => {
      timer = null;
      let n = 0;
      for (const [p, ev] of pending) {
        if (n++ >= 50) break;
        emitEvent('file.changed', { root: root.name, path: p, via: 'watch', change: ev });
      }
      if (pending.size > 50) emitEvent('file.changed', { root: root.name, path: null, via: 'watch', coalesced: pending.size - 50 });
      pending.clear();
    };
    try {
      fs.watch(root.real, { recursive: true }, (ev, fn) => {
        if (!fn) return;
        const rel = String(fn).split(path.sep).join('/');
        const parts = rel.split('/');
        if (parts.some((p) => SKIP_DIRS.has(p))) return;
        if (/junolink-audit\.log/.test(rel) || /\.junolink-tmp-/.test(rel)) return;
        pending.set(rel, ev);
        if (!timer) timer = setTimeout(flush, 1000);
      });
    } catch (e) { console.error('[junolink] event watch failed for root ' + root.name + ': ' + e.message); }
  }
}
let lastCertWarnDay = null;
function checkCertWarning() {
  const d = certDaysLeft();
  if (d == null) return;
  const today = new Date().toISOString().slice(0, 10);
  if (d <= CERT_WARN_DAYS && lastCertWarnDay !== today) {
    lastCertWarnDay = today;
    emitEvent('cert.warning', { certDaysLeft: d, threshold: CERT_WARN_DAYS });
    audit({ op: 'cert-warning', certDaysLeft: d });
  }
}
resolveBindAddress().then(({ bind, wantTailscale, fallback }) => {
  listenOn(bind, { rebind: false });
  emitEvent('bridge.started',{version:VERSION,bind,port:PORT,plugins:[...PLUGINS.keys()]});
  startEventWatchers(); checkCertWarning(); setInterval(checkCertWarning,3600000).unref?.();
  if (wantTailscale && fallback) watchAndRebindFromLocalhost();
}).catch((e) => {
  console.error('[junolink] failed to resolve bind address: ' + (e && e.message ? e.message : e));
  process.exit(1);
});
