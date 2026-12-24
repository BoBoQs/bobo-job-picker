#!/bin/sh
# heartbeat older than 1h -> log alert (agent is one-shot; watchdog guards the box side)
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "${AGENT_DIR:-$SCRIPT_DIR}" || exit 1
now=$(date +%s); hb=$(cat heartbeat 2>/dev/null || echo 0)
if [ $((now-hb)) -gt 3600 ]; then echo "$(date) STALE heartbeat age=$((now-hb))s" >> watchdog.log; else echo "$(date) OK age=$((now-hb))s" >> watchdog.log; fi
