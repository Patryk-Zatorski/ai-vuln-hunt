# Targets

Each `targets/<name>.json` defines one program the pipeline can hunt. Everything
downstream (clone → bug-class grep → triage → diff-watcher) is driven by it, so
onboarding a new target is: drop a JSON file, clone, arm the watcher.

## Schema

| field | meaning |
|-------|---------|
| `name` | short id; also the output namespace (`out/<name>/`, `reports/<name>/`) |
| `repo_url` | git URL to clone |
| `branch` | branch to track |
| `clone_dir` | absolute path for the local clone (keep clones out of this repo) |
| `clone_blob_limit` | partial-clone blob cap, e.g. `200k` (skips big binaries) |
| `rule_profile` | bug-class rule set: `shell` (bash/infra, grep), `web` (JS/TS, semgrep), `python` (semgrep) |
| `scan_globs` | file globs the shell-oriented classes scan (the "shell universe") |
| `watch_path_filter` | ERE; which changed files the watcher triages |
| `program.{platform,handle,asset}` | bounty program metadata; `asset` goes into the LLM scope prompt |
| `lang_hint` | one phrase describing the codebase, e.g. "a Linux distro; mostly bash" |
| `eligibility_bar` | the strict scope text injected verbatim into the triage prompt |

## Add a target

```bash
cp targets/example.json targets/<name>.json   # then edit the fields
bash scripts/clone-target.sh <name>           # clone it
bash scripts/watch-repo.sh <name>             # first run = baseline
# arm the per-target timer (30-min cadence):
systemctl --user enable --now vuln-hunt-watch@<name>.timer
```

Full-sweep (not just diffs) of a target: run `bugclass-grep.sh` over the whole
clone, then the triage runner with `TARGET_JSON=targets/<name>.json`:

```bash
SCAN_GLOBS="$(jq -r '.scan_globs[]' targets/<name>.json)" \
  bash rules/bugclass-grep.sh "$(jq -r .clone_dir targets/<name>.json)" out/<name>/prio.jsonl
TARGET_JSON=targets/<name>.json python3 -I orchestrator/triage_omniroute.py
```

## Rule profiles

| profile | engine | scan with | good `scan_globs` / `watch_path_filter` |
|---------|--------|-----------|-----------------------------------------|
| `shell` | grep (`rules/bugclass-grep.sh`) | zero deps | `*.sh *.bash bin/* install/**` |
| `web` | semgrep + local JS/TS security rules | `scripts/setup-tools.sh` | `*.js *.ts *.jsx *.tsx *.mjs *.cjs` |
| `python` | semgrep + local Python security rules | `scripts/setup-tools.sh` | `*.py` |

`web`/`python` need the one-time bootstrap: `bash scripts/setup-tools.sh`
(installs semgrep via `uv`, clones Apache-2.0 `semgrep-rules` locally — no registry
login, offline, reproducible). The dispatcher `rules/scan.sh` routes by
`rule_profile`; all profiles emit the same candidate JSONL, so triage + the
feedback loop are identical downstream. Override the semgrep rule langs per run
with `SEMGREP_LANGS` if needed.

For a `web` target set `scan_globs` to the JS/TS extensions and `watch_path_filter`
to e.g. `\\.(js|ts|jsx|tsx|mjs|cjs)$`; for `python`, `*.py` and `\\.py$`.
(Rust/Go/Kotlin profiles are the next fast-follow — not built yet.)
