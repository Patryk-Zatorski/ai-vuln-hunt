#!/usr/bin/env bash
# Attack-surface (entry-point) enumeration + triage of a target -- coverage #2.
# Complements sweep.sh (sinks) by hunting SOURCES: trust/privilege boundaries.
# Usage: enum-entrypoints.sh <target> [--scan-only]
set -uo pipefail
HUNT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/target.sh
source "$HUNT/lib/target.sh"
target_load "${1:?usage: enum-entrypoints.sh <target> [--scan-only]}" || exit 1
[ -d "$T_CLONE_DIR/.git" ] || { echo "clone missing; run scripts/clone-target.sh $T_NAME" >&2; exit 1; }

IN="$T_OUT/entrypoints.jsonl"
echo "[entrypoints:$T_NAME] enumerating attack surface (profile '$T_RULE_PROFILE')..."
python3 -I "$HUNT/orchestrator/entrypoints.py"
N=$(grep -c . "$IN" 2>/dev/null) || N=0
echo "[entrypoints:$T_NAME] $N entry point(s) -> $IN"

if [[ "${2:-}" == "--scan-only" ]]; then
  exit 0
fi
if (( N == 0 )); then
  echo "[entrypoints:$T_NAME] nothing to triage."
  exit 0
fi

OUT="$T_OUT/triage-entrypoints.jsonl"
echo "[entrypoints:$T_NAME] triaging through OmniRoute (source->sink reachability)..."
# Independent of the sink sweep (TRIAGE_PRIOR=""); wider context to see callees.
TRIAGE_IN="$IN" TRIAGE_OUT="$OUT" TRIAGE_PRIOR="" TRIAGE_CTX="${TRIAGE_CTX:-30}" \
  python3 -I "$HUNT/orchestrator/triage_omniroute.py"
RC=$?
(( RC != 0 )) && echo "[entrypoints:$T_NAME] triage incomplete (rc=$RC); rerun to resume." >&2
HEAD_SHA="$(git -C "$T_CLONE_DIR" rev-parse --short HEAD 2>/dev/null || echo HEAD)"
python3 -I "$HUNT/orchestrator/log_promotes.py" --target "$T_NAME" \
  --triage "$OUT" --origin "sweep-sources@$HEAD_SHA" 2>/dev/null || true
echo "[entrypoints:$T_NAME] done -> $OUT"