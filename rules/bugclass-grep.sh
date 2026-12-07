#!/usr/bin/env bash
# Static bug-class triage for the omarchy repo (public lane).
# Produces candidate hits as JSONL for the LLM triage sweep.
# Usage: bugclass-grep.sh <path-to-omarchy-repo> <out.jsonl> [changed-files.txt]
#   - 2 args: scan the whole repo (full sweep).
#   - 3rd arg: a file listing repo-relative paths (one per line) to scan ONLY
#     those files — used by watch-repo.sh to triage just a diff.
# Read-only. Does NOT execute anything from the target tree.
set -euo pipefail

REPO="${1:?usage: bugclass-grep.sh <repo> <out.jsonl> [changed-files.txt]}"
OUT="${2:?usage: bugclass-grep.sh <repo> <out.jsonl> [changed-files.txt]}"
FILELIST="${3:-}"
REPO="$(cd "$REPO" && pwd)"
: > "$OUT"

# Test files are out of scope (the eligibility bar excludes "development-only code
# or tests"), so never spend grep hits or LLM calls on them. This mirrors the
# exclusions already in rules/semgrep-scan.sh (web/python) and
# orchestrator/entrypoints.py (_SHELL_EXCL) — keep the three in sync.
#   _TEST_RE  : repo-relative paths to skip in the explicit-file (watch) mode,
#               where rg's --glob exclusions do NOT apply.
#   EXCL_GLOBS: the same set as rg exclusions for the whole-repo walk, where they
#               prune the directory traversal efficiently.
_TEST_RE='(^|/)(tests?|specs?|__tests__|testing)(/|$)|(^|/)test_[^/]*$|[-_.](test|spec)\.[^/]*$'
EXCL_GLOBS=(
  -g '!**/test/**'  -g '!**/tests/**'
  -g '!**/spec/**'  -g '!**/specs/**'
  -g '!**/__tests__/**' -g '!**/testing/**'
  -g '!**/test_*'
  -g '!**/*-test.*' -g '!**/*_test.*'
  -g '!**/*.test.*' -g '!**/*.spec.*' -g '!**/*_spec.*'
)

# Search scope: the whole repo, or just the listed (existing) changed files.
SEARCH=("$REPO")
if [[ -n "$FILELIST" ]]; then
  SEARCH=()
  while IFS= read -r f; do
    [[ -n "$f" ]] || continue
    [[ "$f" =~ $_TEST_RE ]] && continue   # skip test files (out of scope)
    [[ -f "$REPO/$f" ]] && SEARCH+=("$REPO/$f")
  done < "$FILELIST"
  if (( ${#SEARCH[@]} == 0 )); then
    echo "no existing files to scan from $FILELIST -> empty $OUT" >&2
    exit 0
  fi
fi

# rg is run with explicit path args; we never cd into the target tree.
emit() { # class, desc, pattern, globs...
  local class="$1" desc="$2" pat="$3"; shift 3
  local globs=(); for g in "$@"; do globs+=(-g "$g"); done
  # -H/--with-filename: always emit the path prefix. Without it, rg omits the
  # filename when handed a SINGLE file (e.g. a diff that touches one in-scope file
  # after test files are filtered out), which breaks the path:line:text parse below.
  # EXCL_GLOBS must come AFTER the include globs: rg gives precedence to the LAST
  # matching --glob, so the test excludes have to win over a broad include like '*.sh'.
  rg --no-messages --with-filename --line-number --no-heading --color never -e "$pat" \
     "${globs[@]}" "${EXCL_GLOBS[@]}" "${SEARCH[@]}" 2>/dev/null \
  | while IFS= read -r line; do
      local file lno text
      file="${line%%:*}"; rest="${line#*:}"; lno="${rest%%:*}"; text="${rest#*:}"
      # TOCTOU privilege/untrusted gate (see _TOCGATE_KEEP below): when _GATE_ON=1,
      # drop a hit whose file shows no privilege or untrusted-content signal, since
      # a file-race at plain user privilege on the user's own files crosses no
      # boundary. Only the toctou emits set _GATE_ON.
      if [[ "${_GATE_ON:-0}" == 1 && -z "${_TOCGATE_KEEP[${file#$REPO/}]:-}" ]]; then
        continue
      fi
      jq -cn --arg class "$class" --arg desc "$desc" \
            --arg file "${file#$REPO/}" --arg line "$lno" --arg text "$text" \
            '{class:$class, why:$desc, file:$file, line:($line|tonumber), snippet:$text}'
    done >> "$OUT" || true
}

# The "shell universe" to scan for the shell-oriented classes. Overridable per
# target via SCAN_GLOBS (newline-separated, from the target's scan_globs); the
# default is the omarchy set so existing runs are unchanged. The repo-wide '*'
# classes (curl|bash, world-writable chmod, systemd/polkit) stay repo-wide so
# they catch those idioms in any file type.
SHELL=()
if [[ -n "${SCAN_GLOBS:-}" ]]; then
  while IFS= read -r g; do [[ -n "$g" ]] && SHELL+=("$g"); done <<< "$SCAN_GLOBS"
fi
(( ${#SHELL[@]} )) || SHELL=('*.sh' '*.bash' 'bin/*' 'install/**')

# ripgrep anchors a glob that contains '/' (e.g. 'bin/*', 'install/**') to the
# SEARCH ROOT. But the sweep never cd's into the target tree -- it passes the repo
# as an ABSOLUTE path -- and against an absolute root that anchor silently fails to
# match, so whole-repo sweeps saw ZERO files under bin/ or install/ (watch mode was
# unaffected: it passes explicit file paths). Prefix '**/' so such globs match at
# any depth regardless of the root's form. Basename globs like '*.sh' have no '/'
# and are left alone; globs already starting with '**/' or '/' are left alone.
_anchor_fix() {
  local g out=()
  for g in "$@"; do
    if [[ "$g" == */* && "$g" != '**/'* && "$g" != /* ]]; then out+=("**/$g"); else out+=("$g"); fi
  done
  printf '%s\n' "${out[@]}"
}
mapfile -t SHELL < <(_anchor_fix "${SHELL[@]}")
ALL='*'

# TOCTOU privilege/untrusted gate. A time-of-check/time-of-use race only crosses a
# security boundary if a MORE-privileged process is involved (unprivileged user ->
# root) OR untrusted third-party content is being staged (a theme/plugin clone).
# On a single-user desktop, a toctou on the user's own $HOME files at the user's own
# privilege crosses nothing -- and empirically ~99% of toctou candidates are rejected
# on exactly that ground ("operates within the user's home at user privilege; no
# boundary crossed"), which is ~70% of every LLM call the sweep makes. So we only
# emit a toctou candidate from a file that ALSO shows a privilege or untrusted-content
# signal; the rest never cost an LLM call. Validated against all prior triage output:
# retains every file that ever produced a toctou PROMOTE and all but a few verified
# user-space needs-context. Set TOCTOU_GATE=0 to disable (emit all toctou as before).
TOCTOU_GATE="${TOCTOU_GATE:-1}"
declare -A _TOCGATE_KEEP=()
if [[ "$TOCTOU_GATE" == 1 ]]; then
  # privilege: elevation, or any reference to a system path (reading/writing system
  # state implies a root context); untrusted: remote-content ingest / staging dirs.
  _toc_priv='\bsudo\b|\bpkexec\b|\bdoas\b|ExecStart=|setuid|setcap|\bchown\b| -o[= ]root|(^|[^A-Za-z0-9._-])/(etc|usr|opt|boot|srv)/|/var/(lib|log|cache)/|/usr/lib'
  _toc_untr='\b(git|gh)\s+(clone|pull|fetch|repo)\b|\bcurl\b|\bwget\b|/themes?/|/plugins?/|/webapps?/|--install-extension|/current/|\.config/omarchy'
  _toc_globs=(); for g in "${SHELL[@]}"; do _toc_globs+=(-g "$g"); done
  while IFS= read -r kf; do
    [[ -n "$kf" ]] && _TOCGATE_KEEP["${kf#$REPO/}"]=1
  done < <(rg --no-messages -l -e "$_toc_priv" -e "$_toc_untr" \
             "${_toc_globs[@]}" "${EXCL_GLOBS[@]}" "${SEARCH[@]}" 2>/dev/null)
fi

# "Config-as-code" file universes for the untrusted-content class (section 7).
# These are the file types a trusted loader EXECUTES on a desktop (lua modules,
# terminal configs) -- the real sinks for a malicious-theme/plugin RCE. They are
# scanned regardless of SCAN_GLOBS (which is the shell universe) so widening here
# does not subject .lua/.toml to the shell rules above, and vice versa.
LUACODE=('*.lua')
TERMCFG=('*.toml' '*.conf' '*.ini' '**/ghostty/config' '**/ghostty*')

# 1) command injection / unsafe eval — untrusted strings into shell
emit cmd-injection "eval on a variable (possible command injection)" \
  '\beval\b.*\$' "${SHELL[@]}"
emit cmd-injection "remote fetch in command substitution (dynamic url?)" \
  '\$\((curl|wget)[^)]*\$' "${SHELL[@]}"
emit cmd-injection "bash -c / sh -c with interpolation" \
  '(bash|sh)\s+-c\s+["'"'"']?.*\$' "${SHELL[@]}"

# 2) download-then-execute / integrity — curl|bash, no checksum/sig
emit download-exec "pipe remote content straight into a shell" \
  '(curl|wget)\b[^|]*\|\s*(sudo\s+)?(bash|sh)\b' "$ALL"
emit download-exec "download to a file that is later executed" \
  '(curl|wget)\b.*-o\s' "${SHELL[@]}"

# 3) insecure temp / symlink race (TOCTOU)
#    Single-line signals only — the check->use PAIR that defines a TOCTOU spans
#    lines, so these are candidates that the LLM judges with full-hunk context
#    (watch-repo.sh raises TRIAGE_CTX so both halves of the race are visible).
emit insecure-temp "predictable /tmp path (not mktemp)" \
  '(/tmp/[A-Za-z0-9._-]+|/tmp/\$|/var/tmp/)' "${SHELL[@]}"
emit insecure-temp "world-writable chmod" \
  'chmod\s+(-R\s+)?(777|666|o\+w|a\+w)\b' "$ALL"
_GATE_ON="$TOCTOU_GATE"
emit toctou "symlink creation (target may be swapped before use)" \
  '\bln\s+-s' "${SHELL[@]}"
emit toctou "file existence/type/perm check (verify use on same path is race-free)" \
  '(\[\[?\s*-[efdLrwx]\s|\btest\s+-[efdLrwx]\s|\bstat\b|\breadlink\b)' "${SHELL[@]}"
_GATE_ON=0

# 4) privilege boundary — root/sudo-run code consuming user-controlled input
emit priv-sudo "sudo invocation (inspect for user-controlled args)" \
  '\bsudo\b' "${SHELL[@]}"
emit priv-sudo "writes under system paths (root context?)" \
  '>\s*/(etc|usr|opt|boot|lib|srv)/' "${SHELL[@]}"
emit priv-sudo "systemd unit / polkit under repo" \
  'ExecStart=|polkit|pkexec' "$ALL"

# 5) PATH / env hijacking — bare-name binaries in privileged context
emit path-hijack "PATH assignment / prepend" \
  '\bPATH=.*\$PATH|export\s+PATH' "${SHELL[@]}"
emit path-hijack "source/. of a variable or relative path" \
  '^\s*(source|\.)\s+[^/].*\$|^\s*(source|\.)\s+\$' "${SHELL[@]}"

# 6) untrusted-input parsers — themes, webapps, manifests, URLs
emit untrusted-parse "handles a URL argument" \
  '(https?://|\$url|\$URL|\$1.*http)' "${SHELL[@]}"
emit untrusted-parse "reads/evals a config or theme file into shell" \
  '(source|\.)\s+.*(theme|config|\.conf|\.sh)\b' "${SHELL[@]}"

# 7) untrusted-content ingest / inclusion from an untrusted control sphere (CWE-829)
#    The omarchy desktop threat model: a theme/plugin/webapp is installed from a URL
#    the user is talked into, then ITS files are loaded as code by a trusted loader
#    (Hyprland lua, a terminal config, an editor) at the user's own privilege, with
#    NO elevation. CVE-2026-108913 (theme-install RCE) is the accepted precedent.
#    These surface BOTH halves -- the INGEST source and the LOADER sink -- so the
#    LLM (with reachability context) can decide whether a loaded path is actually
#    reachable from untrusted install input. Expect first-party loads here too; the
#    discriminator is provenance, which triage judges, not this grep.

# 7a) ingest: clone/pull a remote repo => an attacker-authored tree enters the fs
emit untrusted-content "clones/pulls a remote repo (untrusted files enter the tree)" \
  '\b(git|gh)\s+(clone|pull|fetch|repo\s+clone)\b' "${SHELL[@]}"
emit untrusted-content "fetches remote content into a config/theme/plugin/webapp dir" \
  '(curl|wget|git\s+clone)\b[^\n]*(\.config|/themes?/|/plugins?/|/webapps?/|current/)' "${SHELL[@]}"

# 7b) loader sink (shell): source/. a file from a user/theme/plugin-controlled dir
emit untrusted-content "sources a file from a user/theme/plugin-controlled dir" \
  '^\s*(source|\.)\s+[^\n]*(\$HOME/\.config|/\.config/|/themes?/|/plugins?/|current/|\$THEME)' "${SHELL[@]}"

# 7c) loader sink (lua): dynamic file loads, and any require of a theme/current/
#     plugin path -- the exact CVE-2026-108913 pattern (require of a staged theme).
emit untrusted-content "lua dynamic file load (dofile/loadfile/load)" \
  '\b(dofile|loadfile|load)\s*\(' "${LUACODE[@]}"
emit untrusted-content "lua require of a theme/current/plugin-controlled path" \
  '\brequire\w*\b[^\n]*(current|theme|plugin)' "${LUACODE[@]}"

# 7d) loader sink (terminal): a terminal config includes/imports another file,
#     which can set the program the terminal launches.
emit untrusted-content "terminal config includes/imports another file" \
  '^\s*(include|config-file)\b|^\s*import\s*=' "${TERMCFG[@]}"

# 7e) editor extension install from a manifest field (e.g. vscode.json 'extension')
emit untrusted-content "installs an editor extension (verify the id is not attacker-set)" \
  '--install-extension\b' "${SHELL[@]}"

echo "wrote candidates: $(wc -l < "$OUT") -> $OUT" >&2
