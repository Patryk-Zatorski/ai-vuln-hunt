#!/usr/bin/env bash
# Robust shallow+partial clone of a target's branch, code only (skip big blobs).
# Retries on a flaky link.  Usage: clone-target.sh <target>
set -uo pipefail
HUNT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../lib/target.sh
source "$HUNT/lib/target.sh"
target_load "${1:?usage: clone-target.sh <target>}" || exit 1

# Be patient with slow/stalling transfers instead of aborting early.
git config --global http.lowSpeedLimit 1000
git config --global http.lowSpeedTime 60
git config --global http.postBuffer 524288000

DEST="$T_CLONE_DIR"
base="$(basename "$DEST")"
mkdir -p "$(dirname "$DEST")"
rm -rf "$DEST"
cd "$(dirname "$DEST")"

for attempt in 1 2 3 4 5; do
  echo ">>> [$T_NAME] attempt $attempt"
  if git clone --depth 1 --single-branch --branch "$T_BRANCH" \
        --filter="blob:limit=$T_BLOB_LIMIT" -q "$T_REPO_URL" "$base" 2>&1; then
    echo ">>> clone ok on attempt $attempt"
    break
  fi
  echo ">>> attempt $attempt failed, cleaning and retrying"
  rm -rf "$base"
  sleep 5
done

cd "$DEST" 2>/dev/null || { echo "CLONE FAILED after retries"; exit 1; }
echo "target: $T_NAME"
echo "branch: $(git branch --show-current)"
echo "HEAD: $(git log -1 --format='%h %ci %s')"
echo "tracked files: $(git ls-files | wc -l)"
echo "DONE"
