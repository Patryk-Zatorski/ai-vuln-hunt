#!/usr/bin/env bash
# Target config loader for the bash side of the pipeline.
# Source this, then call:  target_load <name|path-to-json>
# It exports T_* vars and TARGET_JSON, and creates the per-target out/report dirs.
#
# Requires: jq.

# shellcheck disable=SC2155
target_load() {
  local arg="${1:?target_load <name|path>}"
  local hunt; hunt="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  command -v jq >/dev/null || { echo "target_load: jq not found" >&2; return 1; }

  local json
  if [[ -f "$arg" ]]; then json="$arg"; else json="$hunt/targets/$arg.json"; fi
  [[ -f "$json" ]] || { echo "target_load: no such target config: $json" >&2; return 1; }

  TARGET_JSON="$(cd "$(dirname "$json")" && pwd)/$(basename "$json")"
  export TARGET_JSON

  export T_NAME="$(jq -r '.name' "$json")"
  export T_REPO_URL="$(jq -r '.repo_url' "$json")"
  export T_BRANCH="$(jq -r '.branch' "$json")"
  T_CLONE_DIR="$(jq -r '.clone_dir' "$json")"
  T_CLONE_DIR="${T_CLONE_DIR/#\~/$HOME}"   # expand a leading ~ (no username in configs)
  export T_CLONE_DIR
  export T_BLOB_LIMIT="$(jq -r '.clone_blob_limit // "200k"' "$json")"
  export T_RULE_PROFILE="$(jq -r '.rule_profile // "shell"' "$json")"
  export T_WATCH_FILTER="$(jq -r '.watch_path_filter' "$json")"
  export T_ASSET="$(jq -r '.program.asset // .name' "$json")"
  # Newline-separated scan globs (consumed by bugclass-grep.sh as SCAN_GLOBS).
  export T_SCAN_GLOBS="$(jq -r '.scan_globs[]?' "$json")"

  export T_OUT="$hunt/out/$T_NAME"
  export T_REPORTS="$hunt/reports/$T_NAME"
  export T_STATE="$T_OUT/last-seen.sha"
  mkdir -p "$T_OUT" "$T_REPORTS"

  [[ "$T_NAME" != "null" && -n "$T_NAME" ]] || { echo "target_load: bad config (no name): $json" >&2; return 1; }
  return 0
}
