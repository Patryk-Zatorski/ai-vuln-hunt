#!/usr/bin/env bash
# Full-repo bug-class scan + triage of a target (not just the diff the watcher does).
# Usage: sweep.sh <target> [--scan-only]
set -uo pipefail
HUNT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/target.sh
source "$HUNT/lib/target.sh"
target_load "${1:?usage: sweep.sh <target> [--scan-only]}" || exit 1
[ -d "$T_CLONE_DIR/.git" ] || { echo "clone missing; run scripts/clone-target.sh $T_NAME" >&2; exit 1; }

PRIO="$T_OUT/prio.jsonl"
echo "[sweep:$T_NAME] scanning whole repo via '$T_RULE_PROFILE' profile..."
RULE_PROFILE="$T_RULE_PROFILE" SCAN_GLOBS="$T_SCAN_GLOBS" \
  bash "$HUNT/rules/scan.sh" "$T_CLONE_DIR" "$PRIO"
N=$(grep -c . "$PRIO" 2>/dev/null) || N=0
echo "[sweep:$T_NAME] $N candidates -> $PRIO"

if [[ "${2:-}" == "--scan-only" ]]; then
  exit 0
fi
echo "[sweep:$T_NAME] triaging through OmniRoute (feedback-filtered, resumable)..."
TRIAGE_PRIOR="" python3 -I "$HUNT/orchestrator/triage_omniroute.py"
HEAD_SHA="$(git -C "$T_CLONE_DIR" rev-parse --short HEAD 2>/dev/null || echo HEAD)"
python3 -I "$HUNT/orchestrator/log_promotes.py" --target "$T_NAME" \
  --triage "$T_OUT/triage-omniroute.jsonl" --origin "sweep-sinks@$HEAD_SHA" 2>/dev/null || true
echo "[sweep:$T_NAME] done -> $T_OUT/triage-omniroute.jsonl"
