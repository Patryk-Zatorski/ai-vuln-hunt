#!/usr/bin/env bash
# Bug-class scan dispatcher. Routes to the right rule profile and emits the common
# candidate JSONL contract. Usage: scan.sh <repo> <out.jsonl> [changed-files.txt]
#
# Env:
#   RULE_PROFILE  shell | web | python   (default: shell)
#   SCAN_GLOBS    (shell profile) newline-separated globs
#   SEMGREP_LANGS (web/python) override the semgrep rule langs
set -uo pipefail
HUNT="$(cd "$(dirname "$0")/.." && pwd)"
PROFILE="${RULE_PROFILE:-shell}"

case "$PROFILE" in
  shell)
    exec bash "$HUNT/rules/bugclass-grep.sh" "$@" ;;
  web)
    SEMGREP_LANGS="${SEMGREP_LANGS:-javascript typescript}" \
      exec bash "$HUNT/rules/semgrep-scan.sh" "$@" ;;
  python)
    SEMGREP_LANGS="${SEMGREP_LANGS:-python}" \
      exec bash "$HUNT/rules/semgrep-scan.sh" "$@" ;;
  *)
    echo "scan.sh: unknown RULE_PROFILE '$PROFILE' (want shell|web|python)" >&2
    exit 1 ;;
esac
