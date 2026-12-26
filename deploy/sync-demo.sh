#!/usr/bin/env bash
set -euo pipefail

# Sync bobo-job-picker files to a remote demo host and verify HTTP 200 + tool visibility.
# Default is dry-run unless --apply is explicitly passed.
# Usage:
#   ./deploy/sync-demo.sh --remote-host <ssh-alias> --remote-dir <target-dir> --demo-url <url> [--apply]
# Env overrides: DEMO_SSH_HOST, DEMO_REMOTE_DIR, DEMO_URL, DEMO_PORT, DEMO_TOKEN_ENV

REMOTE_HOST="${DEMO_SSH_HOST:-}"
REMOTE_DIR="${DEMO_REMOTE_DIR:-}"
DEMO_URL="${DEMO_URL:-}"
DEMO_PORT="${DEMO_PORT:-8765}"
RESTART_CMD="${DEMO_RESTART_CMD:-}"
APPLY=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --remote-host) REMOTE_HOST="${2:-}"; shift 2 ;;
    --remote-dir) REMOTE_DIR="${2:-}"; shift 2 ;;
    --demo-url) DEMO_URL="${2:-}"; shift 2 ;;
    --port) DEMO_PORT="${2:-}"; shift 2 ;;
    --restart-cmd) RESTART_CMD="${2:-}"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    -h|--help)
      sed -n '3,9p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown arg: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

MANIFEST=(
  main.py
  harness.py
  app.py
  browser_job.py
  browser_bridge.mjs
  scheduler.py
  agent_eval.py
  tests.py
  eval.py
  eval_set.jsonl
  eval_set_ext.jsonl
  verify.py
  demo.html
  watchdog.sh
  RULES.md
  README.md
  FIXED.md
  CONTRIBUTORS.md
  LICENSE
  .env.example
  .github/workflows/ci.yml
)

REQUIRED_TOOLS=(
  browser_check_gate
  job_pipeline_run
  job_schedule_plan
  job_schedule_status
  job_schedule_control
  job_schedule_run_slot
  job_accept_live
)

echo "=== bobo-job-picker demo sync manifest check ==="
MISSING=0
for f in "${MANIFEST[@]}"; do
  if [ ! -f "${REPO_ROOT}/${f}" ]; then
    echo "MISSING: ${f}" >&2
    MISSING=1
  else
    echo "OK: ${f}"
  fi
done
if [ "$MISSING" -ne 0 ]; then
  echo "Manifest check failed." >&2
  exit 1
fi

echo "Excluded runtime/secret files: .env, agent.db*, usage.json*, trace.jsonl, eval.jsonl, heartbeat, workspace/, __pycache__/"

if [ "$APPLY" -eq 0 ]; then
  echo ""
  echo "=== DRY-RUN plan (pass --apply to execute) ==="
  TARGET_HOST="${REMOTE_HOST:-<ssh-alias>}"
  TARGET_DIR="${REMOTE_DIR:-<remote-dir>}"
  TARGET_URL="${DEMO_URL:-<demo-url>}"
  echo "1) Sync ${#MANIFEST[@]} files via rsync (no --delete, preserves runtime .env and agent.db):"
  echo "   rsync -av --relative ${MANIFEST[*]} ${TARGET_HOST}:${TARGET_DIR}/"
  echo "2) Syntax check on remote host:"
  echo "   ssh ${TARGET_HOST} 'cd ${TARGET_DIR} && python3 -m py_compile main.py harness.py app.py browser_job.py scheduler.py agent_eval.py tests.py eval.py verify.py && node --check browser_bridge.mjs'"
  echo "3) Restart harness (pass --restart-cmd if managed by systemd/supervisor):"
  if [ -n "$RESTART_CMD" ]; then
    echo "   ssh ${TARGET_HOST} '${RESTART_CMD}'"
  else
    echo "   ssh ${TARGET_HOST} 'cd ${TARGET_DIR} && pkill -f \"harness.py\" || true; sleep 1; nohup python3 harness.py --host 0.0.0.0 --port ${DEMO_PORT} >harness.log 2>&1 </dev/null &'"
  fi
  echo "4) Verify demo URL HTTP 200:"
  echo "   curl -sS -o /dev/null -w \"%{http_code}\\n\" ${TARGET_URL}"
  echo "5) Verify new tools visible in /api/state (pass X-Agent-Token when AGENT_TOKEN is set):"
  echo "   curl -fsS -H \"X-Agent-Token: \${AGENT_TOKEN:-}\" \"${TARGET_URL%/}/api/state\" | python3 -c \"import json,sys; t=set(json.load(sys.stdin).get('tools',[])); req={'browser_check_gate','job_pipeline_run','job_schedule_plan','job_schedule_status','job_schedule_control','job_schedule_run_slot','job_accept_live'}; print('missing:', sorted(req-t))\""
  exit 0
fi

if [ -z "$REMOTE_HOST" ] || [ -z "$REMOTE_DIR" ]; then
  echo "ERROR: --remote-host and --remote-dir are required with --apply" >&2
  exit 2
fi

(
  cd "${REPO_ROOT}"
  rsync -av --relative "${MANIFEST[@]}" "${REMOTE_HOST}:${REMOTE_DIR}/"
)

ssh "${REMOTE_HOST}" "cd '${REMOTE_DIR}' && python3 -m py_compile main.py harness.py app.py browser_job.py scheduler.py agent_eval.py tests.py eval.py verify.py && (command -v node >/dev/null && node --check browser_bridge.mjs || echo 'node not installed; skipped js check')"

if [ -n "$RESTART_CMD" ]; then
  ssh "${REMOTE_HOST}" "${RESTART_CMD}"
else
  ssh "${REMOTE_HOST}" "cd '${REMOTE_DIR}' && pkill -f 'harness.py' || true; sleep 1; nohup python3 harness.py --host 0.0.0.0 --port '${DEMO_PORT}' >harness.log 2>&1 </dev/null &"
fi

if [ -n "$DEMO_URL" ]; then
  CODE="$(curl -sS -m 15 -o /dev/null -w "%{http_code}" "${DEMO_URL}")"
  echo "Demo URL HTTP status: ${CODE}"
  if [ "$CODE" != "200" ]; then
    echo "ERROR: expected HTTP 200 from ${DEMO_URL}" >&2
    exit 1
  fi
  if [ -n "${AGENT_TOKEN:-}" ]; then
    curl -fsS -m 15 -H "X-Agent-Token: ${AGENT_TOKEN}" "${DEMO_URL%/}/api/state" | python3 -c '
import json, sys
data = json.load(sys.stdin)
tools = set(data.get("tools") or [])
need = {"browser_check_gate","job_pipeline_run","job_schedule_plan","job_schedule_status","job_schedule_control","job_schedule_run_slot","job_accept_live"}
miss = sorted(need - tools)
print("tools_count:", len(tools), "missing:", miss)
print("dailySchedule_day:", (data.get("dailySchedule") or {}).get("day"), "slots:", len((data.get("dailySchedule") or {}).get("slots") or []))
sys.exit(1 if miss else 0)
'
  else
    echo "NOTE: AGENT_TOKEN not set locally; verify /api/state tool visibility with X-Agent-Token header on target host."
  fi
fi
