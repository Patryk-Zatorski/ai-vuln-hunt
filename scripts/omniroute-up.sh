#!/usr/bin/env bash
# Stand up (or restart) OmniRoute as an AI gateway.
# Idempotent: safe to re-run. Needs docker daemon access (run with sudo, or
# add yourself to the `docker` group first).
#
#   sudo bash scripts/omniroute-up.sh                # localhost only (default)
#   sudo bash scripts/omniroute-up.sh ens37          # also on that iface's IP
#   sudo bash scripts/omniroute-up.sh 192.168.53.128 # also on that literal IP
#
# 127.0.0.1 is ALWAYS bound (so the in-VM pipeline keeps using localhost); an
# extra interface name or IP is additionally bound for host access. An interface
# name is resolved to its current IPv4 each run, so it survives a DHCP change.
set -euo pipefail

IMAGE="diegosouzapw/omniroute:latest"
NAME="omniroute"
VOLUME="omniroute-data"
PORT=20128

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# Resolve the optional extra bind target (arg 1) to an IP.
EXTRA_IP=""
if [[ -n "${1:-}" ]]; then
  if [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    EXTRA_IP="$1"
  elif ip link show "$1" >/dev/null 2>&1; then
    EXTRA_IP="$(ip -4 -o addr show dev "$1" scope global 2>/dev/null \
                | awk '{print $4}' | cut -d/ -f1 | head -1)"
    [[ -n "$EXTRA_IP" ]] || die "interface '$1' has no global IPv4 address"
    say "Interface '$1' -> $EXTRA_IP"
  else
    die "'$1' is neither a dotted IPv4 nor an existing interface name"
  fi
fi

say "Pulling $IMAGE (skip if already current)"
docker pull "$IMAGE"

# The README says the data dir is /app/data; the env reference says /data and a
# default of ~/.omniroute. Read it straight off the image so the volume lands in
# the right place and state actually persists.
DATA_DIR="$(docker image inspect "$IMAGE" \
  --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | sed -n 's/^DATA_DIR=//p' | head -1)"
if [[ -z "${DATA_DIR:-}" ]]; then
  WORKDIR="$(docker image inspect "$IMAGE" --format '{{.Config.WorkingDir}}')"
  DATA_DIR="${WORKDIR:-/app}/data"
fi
say "Container data dir resolved to: $DATA_DIR"

say "Replacing any existing '$NAME' container"
docker rm -f "$NAME" >/dev/null 2>&1 || true

PORT_ARGS=(-p "127.0.0.1:${PORT}:${PORT}")
if [[ -n "$EXTRA_IP" ]]; then
  PORT_ARGS+=(-p "${EXTRA_IP}:${PORT}:${PORT}")
  say "Starting OmniRoute (bound to 127.0.0.1 and ${EXTRA_IP}, API-key gate ON)"
else
  say "Starting OmniRoute (bound to 127.0.0.1 only, API-key gate ON)"
fi
docker run -d \
  --name "$NAME" \
  --restart unless-stopped \
  --stop-timeout 40 \
  "${PORT_ARGS[@]}" \
  -v "${VOLUME}:${DATA_DIR}" \
  -e REQUIRE_API_KEY=true \
  "$IMAGE" >/dev/null

say "Waiting for the gateway to answer on 127.0.0.1:${PORT} ..."
ok=0
for i in $(seq 1 60); do
  if curl -fsS -o /dev/null "http://127.0.0.1:${PORT}/v1/models" 2>/dev/null \
     || curl -fsS -o /dev/null "http://127.0.0.1:${PORT}/" 2>/dev/null; then
    ok=1; break
  fi
  sleep 1
done

echo
if [[ "$ok" == 1 ]]; then
  say "OmniRoute is UP."
else
  say "Port not answering yet — check: docker logs $NAME"
fi
cat <<EOF

  Dashboard : http://localhost:${PORT}${EXTRA_IP:+   (from host: http://${EXTRA_IP}:${PORT})}
  API base  : http://localhost:${PORT}/v1   (OpenAI-compatible)
  Bound to  : 127.0.0.1${EXTRA_IP:+ and ${EXTRA_IP}}
  API gate  : REQUIRE_API_KEY=true  (every /v1 call needs a gateway key)

  Manage:
    docker logs -f ${NAME}
    docker restart ${NAME}
    docker rm -f ${NAME}      # stop & remove (state kept in volume '${VOLUME}')

  Next: open the dashboard, set the admin password, then see
  config/OMNIROUTE-SETUP.md for the Gemini key + per-model combo steps.
EOF
