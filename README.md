# vuln-hunt

An LLM-assisted vulnerability-triage pipeline for bug-bounty targets. It clones a
target repo, runs bug-class static scans (grep heuristics + semgrep), and triages
the candidates with an LLM against the program's eligibility bar — classifying each
as **promote / reject / needs-context**. A per-target diff watcher re-triages only
the code that changes, on a timer.

## Architecture

```
targets/<name>.json      one target = repo + rule profile + scope/eligibility prompt
  │
  ├─ scripts/clone-target.sh      partial-clone the repo into ~/hunt-targets/<name>/
  ├─ rules/bugclass-grep.sh       bug-class grep heuristics      ─┐
  ├─ rules/semgrep-scan.sh        semgrep (web / python profiles) ─┤→ out/<name>/prio.jsonl
  │
  └─ orchestrator/triage_omniroute.py   LLM triage via OmniRoute  → out/<name>/triage-*.jsonl
         (symbols.py enriches context, feedback.py applies known-FP lessons)
                                         │
     scripts/watch-repo.sh              └→ orchestrator/log_promotes.py → ~/vuln-hunt-promotes.txt
       (diff-only re-triage on a timer)
```

Two lanes (`config/lanes.yaml`): a *public* lane for bulk triage of public source,
routed through the OmniRoute gateway, and a *sensitive* lane handled by a Claude Code
agent. No PoCs or secrets go to the public lane.

## Setup

```bash
cp config/.env.example config/.env   # set OMNIROUTE_API_KEY + OMNIROUTE_MODEL
sudo bash scripts/omniroute-up.sh    # OmniRoute gateway on 127.0.0.1:20128
bash scripts/setup-tools.sh          # install semgrep + fetch rules/semgrep-rules
```

See `config/OMNIROUTE-SETUP.md` for the gateway (add your provider key(s) in its
dashboard). `config/.env` and `rules/semgrep-rules/` are gitignored.

## Run a target

```bash
bash scripts/clone-target.sh <name>     # clone it
bash scripts/watch-repo.sh <name>        # first run = baseline
systemctl --user enable --now vuln-hunt-watch@<name>.timer   # 30-min cadence
```

Target schema and full-sweep mode: [`targets/README.md`](targets/README.md).

## Dashboard

A browser dashboard (`dashboard/server.py`, stdlib-only) for working the promote
backlog: a three-column checklist (Inbox → Human review → Archive), per-target stats
(including how many candidates are still **waiting for OmniRoute/Gemini**), and a
banner link to the OmniRoute gateway.

- **Triage with Claude** — runs a headless `claude` CLI gate-3 pass on a promote;
  `needs-human` / `confirmed` verdicts auto-escalate to Human review, `likely-fp` stays
  in the Inbox ready to whitelist.
- **Resolve** moves a promote to the Archive (a holding area — nothing is deleted;
  **Restore** brings it back).
- **Whitelist** records a disposition via `orchestrator/record_disposition.py`, so the
  next pipeline run auto-suppresses the line.

Promotes are read from `db/promotes/promotes.jsonl` (written by `log_promotes.py`)
unioned with the human `~/vuln-hunt-promotes.txt` log; the dashboard's own status lives
in `db/promotes/dashboard-state.json` (both gitignored).

```bash
# set DASHBOARD_TOKEN (+ optionally DASHBOARD_BIND/PORT) in config/.env, then:
python3 -I dashboard/server.py                      # manual run
systemctl --user enable --now vuln-hunt-dashboard.service   # as a service
```

Auth is HTTP Basic (any username, `DASHBOARD_TOKEN` as the password); a token is
**required** to bind anything but localhost. Set `DASHBOARD_BIND` to your host's LAN IP
(and `DASHBOARD_OMNIROUTE_URL` to the host-reachable gateway URL) to reach it from a
browser on another machine.

## Layout

| path | what |
|------|------|
| `targets/` | one JSON per target: repo, rule profile, scope + eligibility prompt |
| `orchestrator/` | triage runners, context enrichment (`symbols.py`), feedback, promote logging |
| `rules/` | bug-class grep + semgrep scanners (`semgrep-rules/` vendored, gitignored) |
| `scripts/` | clone / scan / watch / OmniRoute bring-up + diagnostics |
| `dashboard/` | stdlib web UI: promote checklist, stats, Claude gate-3, whitelisting |
| `systemd/` | per-target watch service + timer (`vuln-hunt-watch@<target>`) + dashboard service |
| `config/` | `.env`, `lanes.yaml`, OmniRoute setup |
| `out/`, `db/`, `reports/` | runtime output — all gitignored |

Clones default to `~/hunt-targets/<name>` (`clone_dir` in each target JSON; a leading
`~` is expanded, so repoint it by editing that field).

## License

MIT — see [LICENSE](LICENSE).
