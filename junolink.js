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
const { spawn } = require('child_process');

const VERSION = '0.5.0';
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

function tokenRole(req) {
  const h = req.headers['authorization'] || '';
  const given = h.startsWith('Bearer ') ? h.slice(7) : '';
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
    return send(res,200,{ok:true,root:root.name,path:body.path,bytes:buf.length,offset:body.offset,size:st2.size});
  }
  if (body.append === true) {
    await fs.promises.appendFile(abs, buf);
    const st2 = await fs.promises.stat(abs);
    audit({ op: 'write-append', root: root.name, path: body.path, bytes: buf.length, ok: true });
    return send(res, 200, { ok: true, root: root.name, path: body.path, bytes: buf.length, size: st2.size });
  }
  const tmp = abs + '.junolink-tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  await fs.promises.writeFile(tmp, buf);
  await fs.promises.rename(tmp, abs);
  audit({ op: 'write', root: root.name, path: body.path, bytes: buf.length, ok: true });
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
  const argv = EXEC_COMMANDS.get(exeBase) || (EXEC_ALLOWLIST.has(exeBase) ? [exe] : null);
  if (!exe || !argv) {
    audit({ op: 'exec', root: root.name, command: exe, ok: false, reason: 'not on allowlist' });
    return send(res, 403, { error: `executable not on allowlist: ${exeBase}` });
  }
  const args = Array.isArray(body.args) ? body.args.map(String) : [];
  let cwdAbs = root.real;
  if (body.cwd) { cwdAbs = resolveInRoot(root, body.cwd); if(!cwdAbs) return send(res,403,{error:'cwd outside root'}); }
  const job = createJob(root, exe, argv, args, cwdAbs, body.verify||null);
  const danger = dangerousPattern(exe,args);
  if (DANGEROUS_APPROVAL && danger && body.approved!==true) { job.status='awaiting-approval'; job.danger=danger; audit({op:'exec-awaiting-approval',job:job.id,danger}); return send(res,202,{ok:true,jobId:job.id,status:job.status,danger}); }
  job.status='queued'; pumpQueue();
  audit({ op: 'exec-start', root: root.name, command: exe, job: job.id, args });
  return send(res, 202, { ok: true, jobId: job.id, status: job.status, queuePosition: queuePosition(job) });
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
function dangerousPattern(exe,args){ const t=exe+' '+args.join(' '); const m=DANGER_PATTERNS.find(r=>r.test(t)); return m?String(m):null; }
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
  const w=METRICS.workers[job.command]||(METRICS.workers[job.command]={jobs:0,ok:0,fail:0,totalMs:0,lastAt:null});
  w.jobs++; if(job.code===0&&job.status==='done')w.ok++;else w.fail++;
  w.totalMs+=Math.max(0,(job.finishedAt||Date.now())-(job.startedAt||Date.now())); w.lastAt=new Date().toISOString();
}
function createJob(root, exe, argv, args, cwdAbs, verify) {
  const id = 'job-'+Date.now().toString(36)+'-'+(++jobSeq);
  const job = { id, status:'queued', root:root.name, command:exe, args, argv, cwd:cwdAbs||root.real,
    group:cwdAbs||root.real, verify:verify||null, verifyResult:null, danger:null,
    code:null, stdoutChunks:[], stderrChunks:[], stdoutBytes:0, stderrBytes:0, error:null, child:null,
    startedAt:null, finishedAt:null, queuedAt:Date.now(), listeners:new Set() };
  JOBS.set(id,job); pruneJobs(); return job;
}
function launchJob(job) {
  const root={name:job.root}; const exe=job.command; const argv=job.argv; const args=job.args; const id=job.id;
  job.status='running'; job.startedAt=Date.now();
  let child;
  try {
    child = spawn(argv[0], [...argv.slice(1), ...args], { cwd: job.cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    job.status = 'error'; job.error = String(e.message).slice(0, 500); job.finishedAt = Date.now();
    audit({ op: 'exec', root: root.name, command: exe, job: id, ok: false, reason: 'spawn failed' }); job.finishedAt=Date.now(); recordQuota(job); pumpQueue(); return job;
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
    recordQuota(job); runVerify(job); pumpQueue();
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
  });
}
function handleExecList(req, res) {
  const jobs = [...JOBS.values()].map((j) => ({
    jobId: j.id, status: j.status, command: j.command, root: j.root,
    code: j.code, startedAt: j.startedAt, finishedAt: j.finishedAt, queuedAt:j.queuedAt, cwd:j.cwd, danger:j.danger,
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
  audit({ op: 'exec-cancel', job: job.id, ok: true });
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

function runVerify(job){
  const v=job.verify||VERIFY_CFG; if(!v||!v.command) return;
  const base=path.basename(String(v.command)).toLowerCase().replace(/\.exe$/,'');
  const argv=EXEC_COMMANDS.get(base)||(EXEC_ALLOWLIST.has(base)?[String(v.command)]:null);
  if(!argv){ job.verifyResult={ok:false,error:'verify command not allowlisted'}; return; }
  const args=Array.isArray(v.args)?v.args.map(String):[];
  try{
    const c=spawn(argv[0],[...argv.slice(1),...args],{cwd:job.cwd,windowsHide:true,stdio:['ignore','pipe','pipe']});
    let out=''; c.stdout.on('data',d=>{out+=d;}); c.stderr.on('data',d=>{out+=d;});
    const t=setTimeout(()=>{try{c.kill();}catch(_){}},60000);
    c.on('close',code=>{clearTimeout(t); job.verifyResult={ok:code===0,code,output:out.slice(-4000),at:new Date().toISOString()}; audit({op:'verify',job:job.id,ok:code===0,code});});
    c.on('error',e=>{job.verifyResult={ok:false,error:String(e.message).slice(0,300)};});
  }catch(e){ job.verifyResult={ok:false,error:String(e.message).slice(0,300)}; }
}
async function handleApprove(req,res){
  let body; try{body=JSON.parse((await readBody(req)).toString('utf8'));}catch(_){return send(res,400,{error:'invalid JSON'});}
  const job=JOBS.get(String(body.job||'')); if(!job) return send(res,404,{error:'unknown job'});
  if(job.status!=='awaiting-approval') return send(res,200,{ok:true,jobId:job.id,status:job.status});
  if(body.approve===false){ job.status='cancelled'; job.finishedAt=Date.now(); audit({op:'exec-rejected',job:job.id}); return send(res,200,{ok:true,jobId:job.id,status:job.status}); }
  job.status='queued'; audit({op:'exec-approved',job:job.id}); pumpQueue();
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
    metrics:METRICS,configReloadedAt:CONFIG_RELOADED_AT,configReloadNote:CONFIG_RELOAD_NOTE};
}
function handleDashboard(req,res){
  const html='<!doctype html><meta charset=utf-8><title>JunoLink</title><body style="font-family:system-ui;margin:2rem"><h1>JunoLink v'+VERSION+'</h1><pre>'+JSON.stringify(statusObj(),null,2).replace(/</g,'&lt;')+'</pre></body>';
  res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'}); res.end(html);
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
    const role=tokenRole(req);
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
resolveBindAddress().then(({ bind, wantTailscale, fallback }) => {
  listenOn(bind, { rebind: false });
  if (wantTailscale && fallback) watchAndRebindFromLocalhost();
}).catch((e) => {
  console.error('[junolink] failed to resolve bind address: ' + (e && e.message ? e.message : e));
  process.exit(1);
});
