#!/usr/bin/env bash
# Capture the actual 500 trace. Reproduce the error in the browser FIRST, then:
#   sudo bash scripts/omniroute-trace.sh
set -uo pipefail
NAME=omniroute
line() { printf '\n\033[1;36m===== %s =====\033[0m\n' "$*"; }

line "error lines from docker logs, last 5 min"
docker logs --since 5m "$NAME" 2>&1 \
  | grep -iE 'error|500|exception|unhandled|ERR_|onboard|bootstrap|provider|validate|fetch|ECONN|ENOTFOUND|throw|stack' \
  | tail -60 || echo "(no matching lines)"

line "app log files in /app/data/logs"
docker exec "$NAME" sh -c 'ls -la /app/data/logs 2>&1; echo "--- tails ---"; for f in /app/data/logs/*; do echo "### $f"; tail -n 40 "$f" 2>&1; done' 2>&1

line "can the container reach Google (Gemini key validation)?"
docker exec "$NAME" sh -c 'command -v curl >/dev/null 2>&1 && curl -s -o /dev/null -w "generativelanguage HTTP %{http_code} in %{time_total}s\n" --max-time 10 https://generativelanguage.googleapis.com/v1beta/models || echo "(curl not in container; trying node)"; command -v node >/dev/null 2>&1 && node -e "fetch(\"https://generativelanguage.googleapis.com/v1beta/models\",{signal:AbortSignal.timeout(10000)}).then(r=>console.log(\"node fetch HTTP\",r.status)).catch(e=>console.log(\"node fetch ERR\",e.name,e.message))"' 2>&1

line "done — paste everything"
