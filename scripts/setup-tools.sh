#!/usr/bin/env bash
# One-time bootstrap for the SAST rule profiles (web/python): installs semgrep via
# uv and clones the local Apache-2.0 semgrep-rules. Idempotent. The shell profile
# needs none of this.
set -euo pipefail
HUNT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.local/bin:$PATH"

if ! command -v semgrep >/dev/null; then
  command -v uv >/dev/null || { echo "need 'uv' (or pipx/pip) to install semgrep" >&2; exit 1; }
  echo "installing semgrep via uv..."
  uv tool install semgrep
fi
echo "semgrep: $(semgrep --version 2>/dev/null | head -1)"

RULES="$HUNT/rules/semgrep-rules"
if [ -d "$RULES/.git" ]; then
  echo "updating semgrep-rules..."; git -C "$RULES" pull --ff-only -q || true
else
  echo "cloning semgrep-rules (Apache-2.0, local rules — no registry login needed)..."
  git clone --depth 1 -q https://github.com/semgrep/semgrep-rules "$RULES"
fi
echo "security rule files: $(find "$RULES" -path '*/security/*' -name '*.yaml' | wc -l)"
echo "DONE"
