#!/usr/bin/env bash
# relentless.sh — self-driving supervisor for the tokens→dollars pipeline.
#
# Whenever the agent stops, this script starts the next one. It re-invokes Codex
# non-interactively with a rotating workload, for a fixed wall-clock budget, and logs
# everything. It never submits anything; the contract it prepends forbids it.
#
# Usage:
#   tools/relentless.sh                 # 60 minutes, all tasks, 20 min per iteration
#   tools/relentless.sh --minutes 90
#   tools/relentless.sh --once          # exactly one iteration (smoke test)
#   tools/relentless.sh --dry-run       # print what it would run, run nothing
#   tools/relentless.sh --task 02       # only run tasks matching 02
#   tools/relentless.sh --tasks-dir <dir>   # default: memory/relentless-tasks
#
# Tasks are operational state (they name targets) — they live in gitignored
# memory/relentless-tasks/, never in tracked files. Generic examples:
# tools/relentless/example-tasks/.
#
# Stop:   touch memory/runs/STOP       (checked before every iteration and every 5s)
# Status: memory/runs/relentless.status
# Logs:   memory/runs/relentless-<stamp>.log

set -uo pipefail

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TASKS_DIR="${RELENTLESS_TASKS_DIR:-$PROJECT/memory/relentless-tasks}"
RUNS_DIR="$PROJECT/memory/runs"
STOP_FILE="$RUNS_DIR/STOP"
STATUS_FILE="$RUNS_DIR/relentless.status"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="$RUNS_DIR/relentless-$STAMP.log"

MINUTES=60
ITER_LIMIT_SECONDS=$((20 * 60))
ONCE=0
DRY_RUN=0
TASK_FILTER=""
MODEL="${RELENTLESS_MODEL:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --minutes) MINUTES="$2"; shift 2 ;;
    --iter-timeout) ITER_LIMIT_SECONDS="$2"; shift 2 ;;
    --once) ONCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --task) TASK_FILTER="$2"; shift 2 ;;
    --tasks-dir) TASKS_DIR="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$RUNS_DIR" "$PROJECT/evidence" "$PROJECT/reports" "$PROJECT/memory"
[[ -f "$STOP_FILE" ]] && { echo "STOP file exists ($STOP_FILE); clear it to run." ; exit 1; }

# ---------------------------------------------------------------- helpers

say() { printf '%s\n' "$*" | tee -a "$LOG"; }

status() {
  printf '%s | iter=%s | task=%s | phase=%s | remaining=%ss\n' \
    "$(date +%H:%M:%S)" "${1:-0}" "${2:--}" "${3:-idle}" "${4:-?}" > "$STATUS_FILE"
}

stopped() { [[ -f "$STOP_FILE" ]]; }

# Portable timeout: run a command in background, kill its process group after N seconds.
run_with_timeout() {
  local secs="$1"; shift
  "$@" &
  local pid=$!
  local waited=0
  while kill -0 "$pid" 2>/dev/null; do
    if stopped; then
      kill -TERM "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      return 143
    fi
    sleep 5
    waited=$((waited + 5))
    status "$ITER" "$CURRENT_TASK" "running" "$((DEADLINE - $(date +%s)))"
    if (( waited >= secs )); then
      kill -TERM "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null
      sleep 3
      kill -KILL "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      return 124
    fi
  done
  wait "$pid"
}

# ---------------------------------------------------------------- workload

# bash 3.2 on macOS has no mapfile
ALL_TASKS=()
while IFS= read -r t; do ALL_TASKS+=("$t"); done < <(ls -1 "$TASKS_DIR"/*.md 2>/dev/null | sort)
if (( ${#ALL_TASKS[@]} == 0 )); then
  echo "no task files in $TASKS_DIR" >&2
  echo "copy examples: cp tools/relentless/example-tasks/*.md $TASKS_DIR/ then adapt to your target" >&2
  exit 1
fi
TASKS=()
for t in "${ALL_TASKS[@]}"; do
  [[ -n "$TASK_FILTER" && "$t" != *"$TASK_FILTER"* ]] && continue
  TASKS+=("$t")
done
if (( ${#TASKS[@]} == 0 )); then
  echo "no task matched filter '$TASK_FILTER'" >&2
  exit 1
fi

CONTRACT="$(cat "$PROJECT/tools/relentless/contract.md")"

build_prompt() {
  local task_file="$1"
  printf '%s\n\n---\n\n# This iteration'"'"'s assignment\n\n%s\n\n---\n\n# Session context\n\n' \
    "$CONTRACT" "$(cat "$task_file")"
  local mins_left=$(( (DEADLINE - $(date +%s)) / 60 ))
  printf 'You are iteration %s of a supervisor loop with %s minutes left in this run.\n' \
    "$ITER" "$mins_left"
  printf 'Previous iterations of this run: see the newest lines of `memory/ledger.md` and\n'
  printf '`memory/targets/*/coverage.md`. Do not repeat work that is already recorded as cleared.\n\n'
  printf 'Work until the assignment is done or you hit a hard blocker, then write your trace and\n'
  printf 'finish. Do not end with a question; make the decision and record it.\n'
}

# ---------------------------------------------------------------- loop

DEADLINE=$(( $(date +%s) + MINUTES * 60 ))
ITER=0
STALLS=0
CURRENT_TASK="-"

say "=== relentless run $STAMP ==="
say "project=$PROJECT budget=${MINUTES}m iter_timeout=${ITER_LIMIT_SECONDS}s tasks=${#TASKS[@]} dry_run=$DRY_RUN"

while :; do
  if stopped; then say "STOP file detected; exiting cleanly."; status "$ITER" "-" "stopped" 0; break; fi
  if (( $(date +%s) >= DEADLINE )); then say "deadline reached; exiting."; status "$ITER" "-" "done" 0; break; fi
  if (( ONCE == 1 && ITER >= 1 )); then say "--once satisfied."; break; fi

  ITER=$((ITER + 1))
  TASK_FILE="${TASKS[$(( (ITER - 1) % ${#TASKS[@]} ))]}"
  CURRENT_TASK="$(basename "$TASK_FILE" .md)"
  REMAINING=$(( DEADLINE - $(date +%s) ))
  say ""
  say "--- iteration $ITER | task=$CURRENT_TASK | remaining=${REMAINING}s ---"
  status "$ITER" "$CURRENT_TASK" "planning" "$REMAINING"

  PROMPT="$(build_prompt "$TASK_FILE")"
  PROMPT_FILE="$RUNS_DIR/prompt-$STAMP-$ITER.md"
  printf '%s\n' "$PROMPT" > "$PROMPT_FILE"
  LAST_MSG="$RUNS_DIR/last-message-$STAMP-$ITER.txt"

  CMD=(codex exec
    --cd "$PROJECT"
    --skip-git-repo-check
    --sandbox workspace-write
    -c 'sandbox_workspace_write.network_access=true'
    --output-last-message "$LAST_MSG")
  [[ -n "$MODEL" ]] && CMD+=(-m "$MODEL")
  CMD+=("$PROMPT")

  if (( DRY_RUN == 1 )); then
    say "[dry-run] would run: ${CMD[0]} ${CMD[1]} ... with prompt $PROMPT_FILE (${#PROMPT} bytes)"
    [[ $ITER -ge 3 ]] && { say "[dry-run] stopping after 3 iterations"; break; }
    continue
  fi

  status "$ITER" "$CURRENT_TASK" "agent-running" "$REMAINING"
  run_with_timeout "$ITER_LIMIT_SECONDS" "${CMD[@]}" >> "$LOG" 2>&1
  RC=$?

  case "$RC" in
    0)   say "iteration $ITER finished ok";;
    124) say "iteration $ITER hit the ${ITER_LIMIT_SECONDS}s timeout (killed)";;
    143) say "iteration $ITER stopped by STOP file";;
    *)   say "iteration $ITER exited rc=$RC"; sleep 10;;
  esac

  MSG_BYTES=0
  if [[ -s "$LAST_MSG" ]]; then
    MSG_BYTES=$(wc -c < "$LAST_MSG" | tr -d ' ')
    say "--- iteration $ITER closing message (${MSG_BYTES} bytes) ---"
    sed -n '1,40p' "$LAST_MSG" | tee -a "$LOG"
  fi

  # A near-empty closing message means the agent bailed out (e.g. a skill gate asking for a slash
  # command that does not exist headless). Count those and slow down instead of burning the budget.
  if (( MSG_BYTES < 300 )); then
    STALLS=$((STALLS + 1))
    say "iteration $ITER looks stalled (short closing message); consecutive stalls=$STALLS"
    if (( STALLS >= 2 )); then
      say "sleeping 120s to avoid a tight loop"
      for _ in $(seq 1 24); do stopped && break; sleep 5; done
      STALLS=0
    fi
  else
    STALLS=0
  fi

  # Detect a documented no-progress pattern and back off rather than spin.
  if (( RC != 0 )); then
    say "backing off 60s before retry"
    for _ in $(seq 1 12); do stopped && break; sleep 5; done
  fi

  status "$ITER" "$CURRENT_TASK" "idle" "$((DEADLINE - $(date +%s)))"
done

say "=== run $STAMP complete: $ITER iteration(s) ==="
say "log: $LOG"
