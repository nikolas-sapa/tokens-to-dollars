#!/usr/bin/env bash
# relentless-watchdog.sh — keeps relentless.sh alive.
#
# The supervisor is a normal background process; anything can kill it (harness cleanup, sleep,
# a crash). This watchdog checks every 60s and restarts it if it is gone, until the deadline.
# Together they implement "whenever the agent stops, it gets prompted back in".
#
# Usage: tools/relentless-watchdog.sh --minutes 60
# Stop:  touch memory/runs/STOP   (both supervisor and watchdog honour it)

set -uo pipefail

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNS="$PROJECT/memory/runs"
STOP_FILE="$RUNS/STOP"
WD_LOG="$RUNS/watchdog.log"
MINUTES=60

while [[ $# -gt 0 ]]; do
  case "$1" in
    --minutes) MINUTES="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$RUNS"
DEADLINE=$(( $(date +%s) + MINUTES * 60 ))

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >> "$WD_LOG"; }

log "watchdog start: budget=${MINUTES}m"

while :; do
  if [[ -f "$STOP_FILE" ]]; then log "STOP file; watchdog exiting"; break; fi
  REMAINING=$(( DEADLINE - $(date +%s) ))
  if (( REMAINING <= 0 )); then log "deadline reached; watchdog exiting"; break; fi

  if ! pgrep -f "tools/relentless.sh" >/dev/null 2>&1; then
    MINS=$(( REMAINING / 60 ))
    (( MINS < 1 )) && MINS=1
    log "supervisor not running; restarting with ${MINS}m"
    ( cd "$PROJECT" && nohup tools/relentless.sh --minutes "$MINS" --iter-timeout 900 \
        >> "$RUNS/supervisor.out" 2>&1 < /dev/null & ) 
    sleep 5
    if pgrep -f "tools/relentless.sh" >/dev/null 2>&1; then
      log "supervisor restarted"
    else
      log "restart failed; will retry in 60s"
    fi
  fi

  sleep 60
done

log "watchdog exit"
