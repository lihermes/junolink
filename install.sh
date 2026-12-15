#!/bin/sh
# JunoLink installer (macOS/Linux). Usage: ./install.sh /path/to/project [port]
set -eu
cd "$(dirname "$0")"
ROOT="${1:-}"; PORT="${2:-7788}"
command -v node >/dev/null || { echo "Node.js 18+ required"; exit 1; }
echo "node: $(node --version)"
if [ -f junolink.config.json ]; then
  echo "config exists, leaving it untouched"
else
  [ -n "$ROOT" ] && [ -d "$ROOT" ] || { echo "usage: ./install.sh /existing/project/dir [port]"; exit 1; }
  ROOT="$ROOT" PORT="$PORT" node -e '
const fs=require("fs"),crypto=require("crypto");
const cfg={token:crypto.randomBytes(32).toString("hex"),readonlyToken:crypto.randomBytes(32).toString("hex"),
port:+process.env.PORT,bind:"tailscale",
roots:[{name:"project",path:process.env.ROOT,write:false}],
allowExec:false,execAllowlist:["git"],execCommands:{},execTimeoutMs:600000,
auditLog:"junolink-audit.log",maxParallelJobs:2,dangerousApproval:true};
fs.writeFileSync("junolink.config.json",JSON.stringify(cfg,null,2));'
  echo "wrote junolink.config.json (random tokens generated; keep them secret)"
fi
echo "start: node junolink-watchdog.js   (or: node junolink.js)"
