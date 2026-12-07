#!/usr/bin/env bash
# Diagnose OmniRoute 500-on-write. Run:  sudo bash scripts/omniroute-diag.sh
# Reproduce the error in the browser FIRST, then run this so the trace is fresh.
set -uo pipefail
NAME=omniroute
line() { printf '\n\033[1;36m===== %s =====\033[0m\n' "$*"; }

line "container status"
docker ps -a --filter "name=$NAME" --format 'status={{.Status}}  image={{.Image}}'

line "last 80 log lines (look for the stack trace / EACCES / SQLITE / DATA_DIR)"
docker logs --tail 80 "$NAME" 2>&1

line "where is DATA_DIR, and is it the mount?"
docker inspect "$NAME" --format 'WorkingDir={{.Config.WorkingDir}}' 2>/dev/null
docker inspect "$NAME" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | grep -iE 'DATA_DIR|MEMORY|PORT|SECRET' || echo "(no DATA_DIR/MEMORY/SECRET in env)"
echo "-- mounts --"
docker inspect "$NAME" --format '{{range .Mounts}}{{.Type}} {{.Name}}{{.Source}} -> {{.Destination}} (rw={{.RW}}){{println}}{{end}}' 2>/dev/null

line "inside container: candidate data dirs, ownership, writability, process user"
docker exec "$NAME" sh -c '
  echo "whoami: $(id 2>/dev/null)";
  echo "DATA_DIR env: ${DATA_DIR:-<unset>}";
  for d in "$DATA_DIR" /app/data /data "$HOME/.omniroute" /root/.omniroute; do
    [ -n "$d" ] || continue
    echo "--- $d ---"; ls -la "$d" 2>&1 | head -15;
    ( touch "$d/.write_test" 2>/dev/null && echo "WRITABLE: yes" && rm -f "$d/.write_test" ) || echo "WRITABLE: NO";
  done
  echo "--- disk ---"; df -h / "$DATA_DIR" 2>/dev/null | sort -u
' 2>&1

line "done — paste everything above"
