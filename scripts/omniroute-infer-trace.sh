#!/usr/bin/env bash
# Watch the gateway while a single inference request runs, to catch where it stalls.
#   sudo bash scripts/omniroute-infer-trace.sh
set -uo pipefail
NAME=omniroute
CFG="$(cd "$(dirname "$0")/.." && pwd)/config/.env"
KEY="$(grep -E '^OMNIROUTE_API_KEY=' "$CFG" | cut -d= -f2- | tr -d '[:space:]')"
BASE="http://localhost:20128/v1"
MODEL="${1:-gemini/gemini-3.5-flash-lite}"   # a lite model that should be fast
LOG=$(mktemp)

line() { printf '\n\033[1;36m===== %s =====\033[0m\n' "$*"; }

line "container egress straight to Gemini (inside the container, 10s cap)"
docker exec "$NAME" sh -c 'node -e "const t=Date.now();fetch(\"https://generativelanguage.googleapis.com/v1beta/models\",{signal:AbortSignal.timeout(10000)}).then(r=>console.log(\"container fetch HTTP\",r.status,\"in\",(Date.now()-t)+\"ms\")).catch(e=>console.log(\"container fetch ERR\",e.name,e.message,\"after\",(Date.now()-t)+\"ms\"))"' 2>&1

line "following gateway logs while one request to $MODEL runs"
docker logs -f --since 1s "$NAME" >"$LOG" 2>&1 &
LOGPID=$!
sleep 1

echo "firing request (30s cap)..."
code=$(curl -s -o /tmp/ort_body.$$ -w '%{http_code}' --max-time 30 "$BASE/chat/completions" \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d "{\"model\":\"$MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"say OK\"}],\"max_tokens\":16}" 2>&1 || echo "curl-timeout")
echo "HTTP code: $code"
echo "body (first 400):"; head -c 400 /tmp/ort_body.$$ 2>/dev/null; echo; rm -f /tmp/ort_body.$$

sleep 2
kill "$LOGPID" 2>/dev/null
line "gateway log lines produced during the request"
grep -ivE '^\[DB\] WAL|HEALTHZ|ProxyHealth|checkpoint' "$LOG" | tail -50
rm -f "$LOG"
line "done — paste everything"
