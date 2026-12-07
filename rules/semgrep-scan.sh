#!/usr/bin/env bash
# Semgrep-backed bug-class scan. Emits the SAME candidate JSONL contract as
# rules/bugclass-grep.sh ({class, why, file, line, snippet}) so the triage runners
# + feedback loop consume it unchanged.
#
#   semgrep-scan.sh <repo> <out.jsonl> [changed-files.txt]
# Env: SEMGREP_LANGS  space-separated rule langs, e.g. "javascript typescript" | "python"
#
# Uses LOCAL rules (rules/semgrep-rules, the Apache-2.0 semgrep/semgrep-rules repo)
# — no registry login, offline, reproducible. Scans only the */security rule dirs.
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"

REPO="${1:?usage: semgrep-scan.sh <repo> <out.jsonl> [changed-files.txt]}"
OUT="${2:?usage: semgrep-scan.sh <repo> <out.jsonl> [changed-files.txt]}"
FILELIST="${3:-}"
HUNT="$(cd "$(dirname "$0")/.." && pwd)"
RULES="$HUNT/rules/semgrep-rules"
REPO="$(cd "$REPO" && pwd)"
: > "$OUT"

command -v semgrep >/dev/null || { echo "semgrep not found (uv tool install semgrep)" >&2; exit 1; }
[ -d "$RULES" ] || { echo "semgrep-rules not found at $RULES (git clone semgrep/semgrep-rules)" >&2; exit 1; }

# --config list = every */security dir under the requested langs.
CONFIGS=()
for lang in ${SEMGREP_LANGS:-}; do
  for d in "$RULES/$lang"/*/security; do [ -d "$d" ] && CONFIGS+=(--config "$d"); done
done
(( ${#CONFIGS[@]} )) || { echo "no security rule dirs for langs: '${SEMGREP_LANGS:-}'" >&2; exit 1; }

# Scan scope: whole repo, or just the listed (existing) changed files.
TARGETS=()
if [[ -n "$FILELIST" ]]; then
  while IFS= read -r f; do [[ -n "$f" && -f "$REPO/$f" ]] && TARGETS+=("$REPO/$f"); done < "$FILELIST"
  (( ${#TARGETS[@]} )) || { echo "no existing files to scan from $FILELIST" >&2; exit 0; }
else
  TARGETS=("$REPO")
fi

# Out-of-scope paths: tests, examples, build/release tooling, vendored deps. Our
# eligibility bars exclude these, so don't spend rules (or later LLM calls) on
# them. Override the whole list with SEMGREP_EXCLUDE="pat1 pat2 ...".
_def_excl="test tests __tests__ test-utils testing *.test.* *.spec.* example examples demo docs dist build out node_modules vendor .storybook storybook-static mock mocks fixtures scripts"
EXCLUDES=()
for p in ${SEMGREP_EXCLUDE:-$_def_excl}; do EXCLUDES+=(--exclude "$p"); done

RAW="$(mktemp)"
# --metrics=off: never phone home about the target. Per-rule timeout + size cap keep it bounded.
semgrep "${CONFIGS[@]}" "${EXCLUDES[@]}" --json --quiet --metrics=off --disable-version-check \
  --timeout 20 --max-target-bytes 2000000 "${TARGETS[@]}" > "$RAW" 2>/dev/null || true

python3 -I - "$RAW" "$REPO" "$OUT" <<'PY'
import sys, json, os
raw, repo, out = sys.argv[1:4]
try:
    data = json.load(open(raw, encoding="utf-8"))
except Exception:
    data = {"results": []}

_cache = {}
def src_line(rel, line):
    # semgrep redacts extra.lines without a login, so read the real line ourselves.
    if line <= 0:
        return ""
    if rel not in _cache:
        try:
            _cache[rel] = open(os.path.join(repo, rel), encoding="utf-8",
                               errors="replace").read().splitlines()
        except Exception:
            _cache[rel] = []
    ls = _cache[rel]
    return ls[line-1].strip()[:300] if 0 < line <= len(ls) else ""

n = 0
with open(out, "a", encoding="utf-8") as f:
    for r in data.get("results", []):
        cid = r.get("check_id", "")
        short = cid.replace("\\", "/").split("/")[-1].split(".")[-1][:60] or "semgrep"
        path = r.get("path", "")
        try:
            rel = os.path.relpath(path, repo)
        except Exception:
            rel = path
        line = (r.get("start") or {}).get("line", 0)
        ex = r.get("extra", {}) or {}
        why = (ex.get("message") or "").strip().replace("\n", " ")[:200]
        f.write(json.dumps({"class": short, "why": why, "file": rel, "line": line,
                            "snippet": src_line(rel, line), "severity": ex.get("severity", "")},
                           ensure_ascii=False) + "\n")
        n += 1
sys.stderr.write(f"semgrep candidates: {n} -> {out}\n")
PY
rm -f "$RAW"
