#!/usr/bin/env bash
# Unattended build loop: each round is a fresh `claude -p` that does one PLAN.md task.
# Start from the repo root, on branch build/iam:  nohup .claude/loop.sh >/dev/null 2>&1 &
# Stops when PROGRESS.md says STATUS: DONE or BLOCKED, after 3 rounds in a row that
# finish or block no task, or after 8 rounds in a row that fail within 2 minutes
# (each followed by a 15-minute wait, to ride out usage limits). Logs go to .loop/.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1
mkdir -p .loop
LOG=.loop/loop.log
CLAUDE=${CLAUDE:-$(command -v claude || echo "$HOME/.local/bin/claude")}
log() { echo "$(date -Is) $*" >>"$LOG"; }

# Tasks that are finished or blocked; the stall guard watches this number.
settled() { grep -cE '^- \[(x|!)\] ' PLAN.md; }

if [ "$(git branch --show-current)" != build/iam ]; then
  log "stop: not on branch build/iam"; exit 1
fi

round=0; stalled=0; quickfail=0
while :; do
  status=$(sed -n 's/^STATUS: *//p' PROGRESS.md | head -1)
  if [ "$status" = DONE ] || [ "$status" = BLOCKED ]; then log "stop: STATUS $status"; break; fi

  round=$((round + 1)); before=$(settled); t0=$(date +%s)
  log "round $round start (settled $before, HEAD $(git rev-parse --short HEAD))"
  "$CLAUDE" -p "$(cat .claude/loop-prompt.md)" --dangerously-skip-permissions --max-turns 400 \
    --output-format stream-json --verbose >".loop/round-$round.jsonl" 2>&1
  rc=$?; secs=$(( $(date +%s) - t0 )); after=$(settled)
  log "round $round end rc=$rc ${secs}s (settled $after, HEAD $(git rev-parse --short HEAD))"

  if [ "$rc" -ne 0 ] && [ "$secs" -lt 120 ]; then
    quickfail=$((quickfail + 1))
    if [ "$quickfail" -ge 8 ]; then log "stop: 8 quick failures in a row"; break; fi
    log "quick failure $quickfail, waiting 15 min"; sleep 900; continue
  fi
  quickfail=0

  if [ "$after" -gt "$before" ]; then stalled=0; else stalled=$((stalled + 1)); fi
  if [ "$stalled" -ge 3 ]; then log "stop: 3 rounds without a finished or blocked task"; break; fi

  # Safety net: the round should have pushed already.
  git push -q origin build/iam >>"$LOG" 2>&1 || log "push failed"
done
