#!/usr/bin/env bash
# Detect new commits on a target's tracked branch and triage ONLY the changed
# code through the OmniRoute lane, with wide (full-hunk) context so multi-line
# bugs like TOCTOU are visible. Idempotent: safe from cron / a systemd timer.
#
#   bash scripts/watch-repo.sh <target>      (target = a targets/<name>.json)
#
# State: out/<target>/last-seen.sha (the last commit we triaged). First run
# records a baseline and does nothing else. Per-run output:
# out/<target>/triage-diff-<sha>.jsonl and a report at reports/<target>/diff-<sha>.md.
set -uo pipefail

HUNT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/target.sh
source "$HUNT/lib/target.sh"
target_load "${1:?usage: watch-repo.sh <target> (a targets/<name>.json)}" || exit 1

REPO="$T_CLONE_DIR"
BRANCH="$T_BRANCH"
STATE="$T_STATE"
CHANGED="$T_OUT/changed-files.txt"
# PRIO is set below once $LAST/$NEW are known (it is keyed to the delta range).
LOCK="$HUNT/out/.watch.lock"

log() { printf '\033[1;36m[watch:%s]\033[0m %s\n' "$T_NAME" "$*"; }
die() { printf '\033[1;31m[watch:%s] ERROR:\033[0m %s\n' "$T_NAME" "$*" >&2; exit 1; }

command -v git >/dev/null || die "git not found"
[[ -d "$REPO/.git" ]] || die "clone not found at $REPO (run scripts/clone-target.sh $T_NAME)"

log "fetching $BRANCH ..."
git -C "$REPO" fetch --deepen=100 origin "$BRANCH" >/dev/null 2>&1 \
  || git -C "$REPO" fetch origin "$BRANCH" >/dev/null 2>&1 \
  || die "fetch failed"
NEW="$(git -C "$REPO" rev-parse "origin/$BRANCH")" || die "cannot resolve origin/$BRANCH"
LAST="$(cat "$STATE" 2>/dev/null || true)"

# Baseline: first ever run just records where we are.
if [[ -z "$LAST" ]]; then
  git -C "$REPO" reset --hard "$NEW" >/dev/null 2>&1 || true
  echo "$NEW" > "$STATE"
  log "baseline recorded at ${NEW:0:12}; nothing to triage yet."
  exit 0
fi

if [[ "$NEW" == "$LAST" ]]; then
  log "no new commits (still ${NEW:0:12})."
  exit 0
fi

log "delta ${LAST:0:12}..${NEW:0:12}"

# Candidate file keyed to this exact delta: a resume tick (baseline held, same
# origin HEAD) reuses the cached scan instead of recomputing it over every file.
RANGE_SHA="${LAST:0:12}_${NEW:0:12}"
PRIO="$T_OUT/prio-diff-$RANGE_SHA.jsonl"

if ! git -C "$REPO" cat-file -e "$LAST^{commit}" 2>/dev/null; then
  log "last-seen commit not in local history; deepening..."
  git -C "$REPO" fetch --deepen=500 origin "$BRANCH" >/dev/null 2>&1 || true
fi
if git -C "$REPO" diff --name-only "$LAST" "$NEW" >/dev/null 2>&1; then
  RANGE_FILES="$(git -C "$REPO" diff --name-only "$LAST" "$NEW")"
else
  log "cannot diff $LAST..$NEW; falling back to the newest commit only."
  RANGE_FILES="$(git -C "$REPO" diff --name-only "${NEW}~1" "$NEW" 2>/dev/null || true)"
fi

# Move the working tree to NEW so the triage runner reads the new code for context.
git -C "$REPO" reset --hard "$NEW" >/dev/null 2>&1 || die "cannot checkout $NEW"

# Keep only files whose bug classes this target's rules understand.
printf '%s\n' "$RANGE_FILES" | grep -E "$T_WATCH_FILTER" | sort -u > "$CHANGED" || true

N_CHANGED=$(grep -c . "$CHANGED" 2>/dev/null) || N_CHANGED=0
if (( N_CHANGED == 0 )); then
  echo "$NEW" > "$STATE"
  log "commits changed no in-scope files; advanced to ${NEW:0:12}."
  exit 0
fi
log "$N_CHANGED in-scope changed file(s)"

# Serialize the expensive scan+triage across targets: one target holds the
# OmniRoute pool at a time, so a big backlog can't starve the quick targets and
# four ticks don't collide. Non-blocking -- if another target holds it, retry
# on the next timer tick. The fd (and thus the lock) is released on exit, even
# if the run is killed.
exec {LOCKFD}>"$LOCK" || die "cannot open lock $LOCK"
if ! flock -n "$LOCKFD"; then
  log "another target holds the triage lock; will retry next tick."
  exit 0
fi

# Bug-class scan (SINKS) + source-side ENTRY POINTS, merged into one candidate
# file keyed by the delta. Build it atomically (tmp + rename) so the cache is
# only ever a COMPLETE scan; a resume tick reuses it instead of re-scanning the
# whole changed-file set. The working tree is already at NEW, so the symbol
# index reflects the new code.
if [[ -s "$PRIO" ]]; then
  log "reusing cached scan for $RANGE_SHA ($(grep -c . "$PRIO" 2>/dev/null || echo 0) candidate(s))"
else
  TMP_PRIO="$PRIO.tmp.$$"
  RULE_PROFILE="$T_RULE_PROFILE" SCAN_GLOBS="$T_SCAN_GLOBS" \
    bash "$HUNT/rules/scan.sh" "$REPO" "$TMP_PRIO" "$CHANGED"
  EP_DIFF="$T_OUT/entrypoints-diff.jsonl"
  EP_CHANGED="$CHANGED" EP_OUT="$EP_DIFF" python3 -I "$HUNT/orchestrator/entrypoints.py" 2>/dev/null || true
  if [[ -s "$EP_DIFF" ]]; then
    N_EP=$(grep -c . "$EP_DIFF" 2>/dev/null) || N_EP=0
    cat "$EP_DIFF" >> "$TMP_PRIO"
    log "+ $N_EP entry-point candidate(s) in the delta"
  fi
  mv -f "$TMP_PRIO" "$PRIO"
fi

N_CAND=$(grep -c . "$PRIO" 2>/dev/null) || N_CAND=0
if (( N_CAND == 0 )); then
  echo "$NEW" > "$STATE"
  log "no bug-class candidates in the delta; advanced to ${NEW:0:12}."
  exit 0
fi
log "$N_CAND candidate(s) -> triaging through OmniRoute (full-hunk context)"

SHORT="${NEW:0:12}"
DIFF_OUT="$T_OUT/triage-diff-$SHORT.jsonl"
# Do NOT truncate: DIFF_OUT is keyed by $NEW, so a resume tick (baseline held,
# same HEAD) reopens this same file and the triage runner skips ids already in
# it (same-sha dedup) to continue where it stopped. Truncating here would wipe
# partial progress every tick and the backlog would never converge. The runner
# opens it in append mode, creating it on the first pass.
# TARGET_JSON is already exported by target_load so the runner uses this target.
TRIAGE_IN="$PRIO" TRIAGE_OUT="$DIFF_OUT" TRIAGE_PRIOR="" TRIAGE_CTX="${TRIAGE_CTX:-40}" \
  TRIAGE_DEADLINE_SEC="${TRIAGE_DEADLINE_SEC:-1500}" \
  python3 -I "$HUNT/orchestrator/triage_omniroute.py"
TRIAGE_RC=$?   # 0 = every candidate triaged; 2 = stopped early (Gemini 429/unavailable)
if (( TRIAGE_RC != 0 )); then
  log "triage incomplete (rc=$TRIAGE_RC) — partial results kept, baseline will HOLD for retry"
fi

# Human report: promotes + needs-context only.
REPORT="$T_REPORTS/diff-$SHORT.md"
python3 -I - "$DIFF_OUT" "$LAST" "$NEW" "$REPORT" "$REPO" "$T_NAME" <<'PY'
import sys, json, collections, subprocess
out, last, new, report, repo, tname = sys.argv[1:7]
rows=[]
try:
    for ln in open(out, encoding="utf-8"):
        try: rows.append(json.loads(ln))
        except: pass
except FileNotFoundError: pass
v=collections.Counter(r.get("verdict","?") for r in rows)
flagged=[r for r in rows if r.get("verdict") in ("promote","needs-context")]
flagged.sort(key=lambda r:(r.get("verdict")!="promote", -(r.get("confidence") or 0)))
try:
    subj=subprocess.run(["git","-C",repo,"log","--oneline",f"{last}..{new}"],
                        capture_output=True,text=True,timeout=20).stdout.strip()
except Exception: subj=""
with open(report,"w",encoding="utf-8") as f:
    f.write(f"# [{tname}] diff triage {last[:12]}..{new[:12]}\n\n")
    f.write(f"- candidates triaged: {len(rows)}\n")
    f.write(f"- verdicts: promote={v.get('promote',0)} needs-context={v.get('needs-context',0)} reject={v.get('reject',0)}\n\n")
    if subj:
        f.write("## Commits\n\n```\n"+subj+"\n```\n\n")
    if not flagged:
        f.write("No promote / needs-context verdicts in this delta.\n")
    else:
        f.write("## To review (manual gate-3 verification required)\n\n")
        for r in flagged:
            f.write(f"### [{r.get('verdict')}] {r.get('bug_class','?')}  (conf {r.get('confidence')})\n")
            f.write(f"- `{r.get('id')}`\n")
            f.write(f"- boundary: {r.get('boundary','')}\n")
            f.write(f"- reason: {r.get('reason','')}\n\n")
print(f"promote={v.get('promote',0)} needs-context={v.get('needs-context',0)} reject={v.get('reject',0)}")
PY

# Append any promotes to the central structured store db/promotes/promotes.jsonl
# (shared across ALL targets, read by the dashboard), regardless of triage rc --
# partial promotes still deserve eyes; dedup by target::id::origin (origin carries
# the sha) handles outage-resume re-diffs.
python3 -I "$HUNT/orchestrator/log_promotes.py" --target "$T_NAME" \
  --triage "$DIFF_OUT" --origin "watch@$SHORT" 2>/dev/null || true

PENDING="$T_OUT/triage-pending.json"
if (( TRIAGE_RC == 0 )); then
  echo "$NEW" > "$STATE"
  rm -f "$PENDING"
  rm -f "$T_OUT"/prio-diff-*.jsonl "$T_OUT"/prio-diff-*.jsonl.tmp.*
  log "done. report: $REPORT   state advanced to $SHORT"
else
  # Do NOT advance the baseline: leaving $STATE at $LAST means next run re-diffs
  # $LAST..origin and re-scans the delta; the runner skips ids already in
  # $DIFF_OUT (same-sha dedup), so it resumes rather than re-charging work.
  # The diff is therefore "saved" until Gemini is available again.
  N_DONE=$(grep -c . "$DIFF_OUT" 2>/dev/null) || N_DONE=0
  python3 -I - "$PENDING" "$LAST" "$NEW" "$N_CAND" "$N_DONE" "$T_NAME" "$REPORT" <<'PY'
import sys, json, time
p, last, new, ncand, ndone, tname, report = sys.argv[1:8]
ncand, ndone = int(ncand), int(ndone)
json.dump({
    "target": tname,
    "status": "waiting-for-gemini",
    "reason": "triage incomplete (upstream rate-limit / model unavailable)",
    "baseline_sha": last, "pending_sha": new,
    "range": f"{last[:12]}..{new[:12]}",
    "candidates": ncand, "triaged_so_far": ndone,
    "remaining": max(0, ncand - ndone),
    "report": report,
    "updated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
}, open(p, "w", encoding="utf-8"), indent=2)
print(f"backlog: {max(0, ncand - ndone)}/{ncand} candidates pending")
PY
  log "triage INCOMPLETE — baseline HELD at ${LAST:0:12}; delta ${LAST:0:12}..${SHORT} retries next run. backlog: $PENDING"
fi
