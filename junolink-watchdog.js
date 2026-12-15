#!/usr/bin/env node
/*
 * JunoLink watchdog: keeps the bridge alive.
 * Spawns junolink.js, probes /health every 10s, restarts the child after
 * 3 consecutive probe failures or on child exit (with backoff, capped).
 * Reads the token from the same config file; never logs it.
 * Usage: node junolink-watchdog.js [path-to-config.json]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const os = require('os');
const { spawn } = require('child_process');

const configPath = process.argv[2] || path.join(__dirname, 'junolink.config.json');
const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
const PORT = cfg.port || 7788;
const useTls = !!(cfg.tls && cfg.tls.cert && cfg.tls.key);
const PROBE_MS = cfg.watchdogProbeMs || 10000;
const MAX_FAILS = cfg.watchdogMaxFails || 3;

function probeHost() {
  if (cfg.bind && cfg.bind !== 'tailscale') return cfg.bind;
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list || []) {
      if (a.family === 'IPv4' && !a.internal) {
        const [o1, o2] = a.address.split('.').map(Number);
        if (o1 === 100 && o2 >= 64 && o2 <= 127) return a.address;
      }
    }
  }
  return '127.0.0.1';
}

let child = null;
let fails = 0;
let restarts = 0;
let stopping = false;

function log(msg) { console.log(`[watchdog ${new Date().toISOString()}] ${msg}`); }

function startChild() {
  child = spawn(process.execPath, [path.join(__dirname, 'junolink.js'), configPath],
    { stdio: 'inherit', windowsHide: true });
  log(`bridge started pid=${child.pid} (restart #${restarts})`);
  child.on('exit', (code) => {
    if (stopping) return;
    log(`bridge exited code=${code}; restarting`);
    scheduleRestart();
  });
}

let restartTimer = null;
function scheduleRestart() {
  if (restartTimer || stopping) return;
  restarts++;
  const delay = Math.min(1000 * 2 ** Math.min(restarts, 5), 30000);
  restartTimer = setTimeout(() => { restartTimer = null; fails = 0; startChild(); }, delay);
}

function probe() {
  if (!child || child.exitCode !== null) return;
  const lib = useTls ? https : http;
  const req = lib.request({
    host: probeHost(), port: PORT, path: '/health', method: 'GET',
    headers: { Authorization: 'Bearer ' + cfg.token },
    rejectUnauthorized: false, timeout: 5000,
  }, (res) => {
    res.resume();
    if (res.statusCode === 200) { if (fails) log('probe ok again'); fails = 0; restarts = 0; }
    else onFail('status ' + res.statusCode);
  });
  req.on('timeout', () => { req.destroy(); onFail('timeout'); });
  req.on('error', (e) => onFail(e.code || e.message));
  req.end();
}

function onFail(why) {
  fails++;
  log(`probe failed (${fails}/${MAX_FAILS}): ${why}`);
  if (fails >= MAX_FAILS && child && child.exitCode === null) {
    log('bridge unresponsive; killing child for restart');
    try { child.kill('SIGKILL'); } catch (_) {}
    // exit handler schedules the restart
  }
}

process.on('SIGINT', () => { stopping = true; if (child) child.kill(); process.exit(0); });
process.on('SIGTERM', () => { stopping = true; if (child) child.kill(); process.exit(0); });

startChild();
setInterval(probe, PROBE_MS);
