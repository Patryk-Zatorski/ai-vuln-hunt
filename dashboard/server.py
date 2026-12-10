#!/usr/bin/env python3
"""
vuln-hunt dashboard — a stdlib-only web UI over the triage pipeline.

Serves a browser dashboard (promotes checklist + per-target stats) and a small
JSON API. Zero third-party deps, matching the rest of the project (run under
`python3 -I`). Reuses the pipeline's own modules for triage context and the
feedback/disposition store.

What it shows / does:
  - Promotes checklist, sourced from db/promotes/promotes.jsonl (written by
    log_promotes.py). Three sections driven by a dashboard-owned status:
    Inbox -> Human Review -> Archive.
  - "Triage with Claude": a background gate-3 pass via the local `claude` CLI
    (headless). needs-human / confirmed verdicts auto-escalate to Human Review.
  - "Whitelist": writes a disposition via orchestrator/record_disposition.py so
    the pipeline auto-suppresses the line on its next run.
  - Per-target stats incl. how many candidates are still waiting for OmniRoute/Gemini
    (out/<target>/triage-pending.json -> remaining).

Config (config/.env or environment; environment wins):
  DASHBOARD_TOKEN         shared secret; required for any non-localhost bind.
                          Auth is HTTP Basic (any username, password == token).
  DASHBOARD_BIND          interface to bind (default 127.0.0.1).
  DASHBOARD_PORT          port (default 20129).
  DASHBOARD_OMNIROUTE_URL banner link (default derived from OMNIROUTE_BASE_URL).
  DASHBOARD_CLAUDE_MODEL  model alias for the gate-3 CLI call (default: opus).
  DASHBOARD_CLAUDE_BIN    path to the `claude` binary (default: PATH lookup).
  DASHBOARD_SYMBOLS       0 to skip symbol-index reachability enrichment.

Run:  python3 -I dashboard/server.py
"""
import os, sys, re, json, time, base64, hmac, shutil, threading, subprocess, queue
import datetime, urllib.parse, socketserver, glob
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
HUNT = os.path.dirname(HERE)
ORCH = os.path.join(HUNT, "orchestrator")
sys.path.insert(0, ORCH)  # reuse the pipeline modules (-I drops the script dir)
import _target, feedback, symbols  # noqa: E402

STATE_DIR = os.path.join(HUNT, "db", "promotes")
STATE_FILE = os.path.join(STATE_DIR, "dashboard-state.json")
STRUCTURED = os.path.join(STATE_DIR, "promotes.jsonl")
TARGETS_DIR = os.path.join(HUNT, "targets")
OUT_DIR = os.path.join(HUNT, "out")
RECORD_DISPOSITION = os.path.join(ORCH, "record_disposition.py")

# "kept" = archived with a deliberate decision NOT to whitelist (keep it re-triaging).
VALID_STATUS = {"new", "in-review", "resolved", "whitelisted", "kept"}


# --------------------------------------------------------------------------- #
# config
# --------------------------------------------------------------------------- #
def _dotenv():
    env = {}
    p = os.path.join(HUNT, "config", ".env")
    try:
        for ln in open(p, encoding="utf-8", errors="replace"):
            ln = ln.strip()
            if not ln or ln.startswith("#") or "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            # strip inline comments and non-printables like the triage runner does
            v = v.split("#", 1)[0] if " #" in v else v
            env[k.strip()] = "".join(c for c in v if c.isprintable()).strip()
    except OSError:
        pass
    return env


_ENV = _dotenv()


def cfg(name, default=""):
    """Environment variable wins over config/.env, which wins over default."""
    return os.environ.get(name) or _ENV.get(name) or default


TOKEN = cfg("DASHBOARD_TOKEN", "")
BIND = cfg("DASHBOARD_BIND", "127.0.0.1")
PORT = int(cfg("DASHBOARD_PORT", "20129"))
# Default to a subscription-covered alias; an EMPTY model makes the CLI pick its
# print default (Fable), which can 429 with "requires usage credits".
CLAUDE_MODEL = cfg("DASHBOARD_CLAUDE_MODEL", "opus")
CLAUDE_BIN = cfg("DASHBOARD_CLAUDE_BIN", "") or shutil.which("claude") or \
    os.path.expanduser("~/.local/share/mise/command-wrappers/bin/claude")
SYMBOLS_ON = cfg("DASHBOARD_SYMBOLS", "1") != "0"
CLAUDE_TIMEOUT = int(cfg("DASHBOARD_CLAUDE_TIMEOUT", "360"))


def _omniroute_url():
    u = cfg("DASHBOARD_OMNIROUTE_URL", "")
    if u:
        return u
    base = cfg("OMNIROUTE_BASE_URL", "http://localhost:20128/v1")
    # strip a trailing /v1 so the link opens the gateway dashboard, not the API
    return re.sub(r"/v1/?$", "", base) or base


OMNIROUTE_URL = _omniroute_url()


# --------------------------------------------------------------------------- #
# promotes: the structured feed written by orchestrator/log_promotes.py
# --------------------------------------------------------------------------- #
def load_promotes():
    """All promotes, keyed '<target>::<id>::<origin>', from db/promotes/promotes.jsonl."""
    out = {}
    try:
        for ln in open(STRUCTURED, encoding="utf-8"):
            ln = ln.strip()
            if not ln:
                continue
            try:
                r = json.loads(ln)
            except json.JSONDecodeError:
                continue
            k = r.get("key")
            if k:
                out[k] = r  # last write wins
    except OSError:
        pass
    return out


# --------------------------------------------------------------------------- #
# dashboard state (mutable, dashboard-owned)
# --------------------------------------------------------------------------- #
_state_lock = threading.Lock()


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            d = json.load(f)
            return d if isinstance(d, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE_FILE)


def _entry(state, key):
    return state.setdefault(key, {"status": "new"})


def update_entry(key, **fields):
    with _state_lock:
        state = load_state()
        e = _entry(state, key)
        e.update(fields)
        e["updated"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        save_state(state)
        return dict(e)


def section_for(status):
    if status in ("resolved", "whitelisted", "kept"):
        return "archive"
    if status == "in-review":
        return "review"
    return "inbox"


# --------------------------------------------------------------------------- #
# per-target stats
# --------------------------------------------------------------------------- #
def list_targets():
    names = []
    try:
        for fn in sorted(os.listdir(TARGETS_DIR)):
            if fn.endswith(".json"):
                names.append(fn[:-5])
    except OSError:
        pass
    return names


def _read_pending(name):
    p = os.path.join(OUT_DIR, name, "triage-pending.json")
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _last_sha(name):
    p = os.path.join(OUT_DIR, name, "last-seen.sha")
    try:
        return open(p, encoding="utf-8").read().strip()[:10]
    except OSError:
        return ""


def _timer_active(name):
    try:
        r = subprocess.run(
            ["systemctl", "--user", "is-active", f"vuln-hunt-watch@{name}.timer"],
            capture_output=True, text=True, timeout=5)
        return r.stdout.strip() == "active"
    except Exception:
        return None


def target_stats(promotes, state):
    # count open promotes per target from merged promotes + state
    open_by_target = {}
    for key, p in promotes.items():
        st = state.get(key, {}).get("status", "new")
        if st in ("new", "in-review"):
            open_by_target[p.get("target")] = open_by_target.get(p.get("target"), 0) + 1
    stats = []
    for name in list_targets():
        pend = _read_pending(name)
        stats.append({
            "name": name,
            "waiting_for_llm": (pend or {}).get("remaining", 0) if pend else 0,
            "pending": pend,
            "open_promotes": open_by_target.get(name, 0),
            "last_sha": _last_sha(name),
            "timer_active": _timer_active(name),
        })
    return stats


def build_state_payload():
    promotes = load_promotes()
    state = load_state()
    items = []
    for key, p in promotes.items():
        e = state.get(key, {})
        status = e.get("status", "new")
        items.append({
            **{k: p.get(k) for k in ("target", "id", "file", "line", "bug_class",
                                     "boundary", "confidence", "reason", "origin",
                                     "ts")},
            "key": key,
            "status": status,
            "section": section_for(status),
            "claude": e.get("claude"),
            "triaging": bool(e.get("triaging")),
            "whitelist_id": e.get("whitelist_id"),
            "note": e.get("note"),
            "updated": e.get("updated"),
        })
    # sort: triaging first, then by confidence desc, then target
    items.sort(key=lambda x: (not x["triaging"],
                              -(x["confidence"] if isinstance(x["confidence"], (int, float)) else 0),
                              x.get("target") or ""))
    return {
        "generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "omniroute_url": OMNIROUTE_URL,
        "targets": target_stats(promotes, state),
        "promotes": items,
        "claude_available": bool(CLAUDE_BIN and os.path.exists(CLAUDE_BIN)),
        "queue_depth": TRIAGE_Q.qsize(),
    }


# --------------------------------------------------------------------------- #
# per-target detail page
# --------------------------------------------------------------------------- #
def _fmt_age(sec):
    if sec is None:
        return None
    sec = max(0, int(sec))
    d, rem = divmod(sec, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d:
        return f"{d}d {h}h ago"
    if h:
        return f"{h}h {m}m ago"
    if m:
        return f"{m}m ago"
    return "just now"


def _parse_promote_ts(ts):
    """'2026-12-06 22:22 CET' -> epoch seconds (local), best-effort."""
    if not ts:
        return None
    try:
        core = " ".join(str(ts).split()[:2])  # drop the trailing tz token
        return datetime.datetime.strptime(core, "%Y-%m-%d %H:%M").timestamp()
    except Exception:
        return None


def _enrolled_epoch(name):
    """Enrollment ~= earliest activity for the target: the oldest file under
    out/<name>/ or reports/<name>/ (git-init happened later and is the same date
    for every target, so it's useless here). Fall back to the target config's
    first commit, then its mtime, for a target that was never scanned."""
    cands = []
    for pat in (os.path.join(OUT_DIR, name, "*"), os.path.join(HUNT, "reports", name, "*")):
        for p in glob.glob(pat):
            try:
                cands.append(os.path.getmtime(p))
            except OSError:
                pass
    if cands:
        return min(cands)
    rel = os.path.join("targets", f"{name}.json")
    try:
        r = subprocess.run(["git", "-C", HUNT, "log", "--diff-filter=A", "--format=%aI",
                            "--", rel], capture_output=True, text=True, timeout=5)
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        if lines:
            return datetime.datetime.fromisoformat(lines[-1]).timestamp()
    except Exception:
        pass
    try:
        return os.path.getmtime(os.path.join(TARGETS_DIR, f"{name}.json"))
    except OSError:
        return None


def _scan_stats(name):
    """(total diff-triage runs, epoch of the most recent scan activity)."""
    reps = glob.glob(os.path.join(HUNT, "reports", name, "diff-*.md"))
    total = len(reps)
    mtimes = []
    for r in reps:
        try:
            mtimes.append(os.path.getmtime(r))
        except OSError:
            pass
    sha = os.path.join(OUT_DIR, name, "last-seen.sha")
    if os.path.exists(sha):
        try:
            mtimes.append(os.path.getmtime(sha))
        except OSError:
            pass
    if total == 0:  # fall back to per-sha triage outputs if no reports were written
        tri = glob.glob(os.path.join(OUT_DIR, name, "triage-diff-*.jsonl"))
        total = len(tri)
        for t in tri:
            try:
                mtimes.append(os.path.getmtime(t))
            except OSError:
                pass
    return total, (max(mtimes) if mtimes else None)


def _system_prompt(name):
    """Exactly what triage_omniroute.py sends to OmniRoute/Gemini as the system msg."""
    try:
        cfg = _target_cfg(name)
        fb = feedback.load(name)
        return (_target.build_sys(cfg)
                + feedback.exemplars_block(fb) + feedback.lessons_block(fb))
    except Exception as e:
        return f"(could not build system prompt: {e})"


def target_detail(name):
    promotes = load_promotes()
    mine = [p for p in promotes.values() if p.get("target") == name]
    now = time.time()
    enrolled = _enrolled_epoch(name)
    pts = [e for e in (_parse_promote_ts(p.get("ts")) for p in mine) if e]
    last_promote = max(pts) if pts else None
    has_promote = last_promote is not None
    # No promotes yet -> "time since last promote" counts from enrollment.
    lp_epoch = last_promote if has_promote else enrolled
    total_scans, last_scan = _scan_stats(name)
    try:
        raw = json.load(open(os.path.join(TARGETS_DIR, f"{name}.json"), encoding="utf-8"))
    except Exception:
        raw = {}
    pend = _read_pending(name)
    return {
        "name": name,
        "enrolled_on": (datetime.datetime.fromtimestamp(enrolled).strftime("%Y-%m-%d")
                        if enrolled else None),
        "enrolled_age": _fmt_age(now - enrolled) if enrolled else None,
        "total_promotes": len(mine),
        "total_scans": total_scans,
        "last_promote_age": _fmt_age(now - lp_epoch) if lp_epoch else None,
        "last_promote_is_enrollment": not has_promote,
        "last_scan_age": _fmt_age(now - last_scan) if last_scan else None,
        "waiting_for_llm": (pend or {}).get("remaining", 0) if pend else 0,
        "pending": pend,
        "last_sha": _last_sha(name),
        "timer_active": _timer_active(name),
        "branch": raw.get("branch"),
        "repo_url": raw.get("repo_url"),
        "asset": (raw.get("program") or {}).get("asset") or name,
        "rule_profile": raw.get("rule_profile"),
        "system_prompt": _system_prompt(name),
    }


# --------------------------------------------------------------------------- #
# Claude gate-3 (headless CLI), run on a single background worker
# --------------------------------------------------------------------------- #
TRIAGE_Q = queue.Queue()
_queued = set()
_queued_lock = threading.Lock()
_idx_cache = {}
_idx_lock = threading.Lock()

GATE3_ADDENDUM = """

--- GATE-3 MANUAL VERIFICATION MODE ---
You are doing the final, human-style gate-3 check on a candidate that another model
already flagged as a 'promote'. Be adversarial and skeptical: most promotes are false
positives. You have read-only Read/Grep/Glob tools over the target source tree — use them
to trace callers and data flow before deciding; do not guess what you can verify. A promote
STANDS only if you can name a concrete, plausible path where ATTACKER-CONTROLLED or
cross-privilege input reaches the dangerous operation shown. If
the input is the user's own/trusted data, the sink is validated/gated, the code runs at
the invoker's own privilege with no boundary crossed, or the path simply isn't visible,
do NOT confirm it.

WHITELISTING — think about this whenever verdict is "likely-fp". Whitelisting records an
INSTANCE disposition keyed on file:line that AUTO-REJECTS this exact line on every future
run, before any model sees it — even after the code on that line changes (as long as it
stays at the same line number). So it permanently removes this spot from the hunt. For a
security-critical sink (eval/exec, sudo/privilege, deserialization, download-then-run) fed
by anything an attacker could get near, that is risky: a future commit that made the input
attacker-controlled would be silently suppressed and never surface. In that case prefer
recommend "no" (leave it un-whitelisted so the watcher re-triages on every change) or
"caution". Recommend "yes" only when the reason it's safe is structural and won't regress
on this line (e.g. the value is a compile-time constant, or the class is simply inapplicable
here).

Return STRICT JSON only (no prose, no markdown fence):
{"verdict": "likely-fp" | "needs-human" | "confirmed",
 "confidence": 0.0-1.0,
 "reasoning": "<= 60 words; cite the specific line/condition that decides it",
 "whitelist": {"recommend": "yes" | "caution" | "no",
     "risk": "<= 40 words: what whitelisting this file:line would BLIND the pipeline to, and the concrete future change that would make it a real bug"},
 "suggested_disposition": {"kind": "instance", "file": "<path>", "line": <int>,
     "bug_class": "<class>", "lesson": "<one line a future triage should learn>"}}

verdict meaning:
- "likely-fp": you are confident this is NOT a real bug -> safe to whitelist. Fill
  suggested_disposition so a human can one-click record it.
- "needs-human": plausible, or you cannot fully rule it out from the code shown -> a human
  must verify with a PoC. suggested_disposition may be null.
- "confirmed": you can see a concrete attacker-controlled source->sink path -> escalate to
  a human for a PoC (this is NOT auto-accepted). suggested_disposition may be null.
"""


def _target_cfg(name):
    path = os.path.join(TARGETS_DIR, f"{name}.json")
    return _target.load(path)


def _index_for(tcfg):
    if not SYMBOLS_ON:
        return None
    name = tcfg["name"]
    with _idx_lock:
        if name in _idx_cache:
            return _idx_cache[name]
    idx = None
    try:
        idx = symbols.load(tcfg["repo"], name, tcfg.get("scan_globs"))
    except Exception:
        idx = None
    with _idx_lock:
        _idx_cache[name] = idx
    return idx


def _context(tcfg, file, line, ctx=40):
    p = os.path.join(tcfg["repo"], file or "")
    try:
        lines = open(p, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return "(source file not found in the local clone)"
    if not isinstance(line, int):
        return "\n".join(lines[:min(len(lines), 2 * ctx)])
    a, b = max(0, line - 1 - ctx), min(len(lines), line + ctx)
    window = "\n".join(f"{i+1}: {lines[i]}" for i in range(a, b))
    idx = _index_for(tcfg)
    if idx is not None:
        try:
            extra = symbols.enrich(idx, file, line)
            if extra:
                window += "\n" + extra
        except Exception:
            pass
    return window


def _run_claude(system_prompt, user_prompt, add_dir=None):
    cmd = [CLAUDE_BIN, "-p", user_prompt, "--output-format", "json",
           "--append-system-prompt", system_prompt]
    if CLAUDE_MODEL:
        cmd += ["--model", CLAUDE_MODEL]
    if add_dir:
        # Let the gate-3 pass read + grep the target clone for deeper context.
        # Read-only tools only — never Edit/Write/Bash, so it can explore but not act.
        cmd += ["--add-dir", add_dir, "--allowed-tools", "Read", "Grep", "Glob"]
    r = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=CLAUDE_TIMEOUT, cwd=HUNT)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "claude exited non-zero").strip()[:400])
    wrapper = json.loads(r.stdout)
    if wrapper.get("is_error"):
        raise RuntimeError(str(wrapper.get("result"))[:400])
    text = wrapper.get("result") or ""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.rstrip().endswith("```"):
            text = text.rstrip()[:-3]
    # tolerate leading/trailing prose around the JSON object
    m = re.search(r"\{.*\}", text.strip(), re.S)
    return json.loads(m.group(0) if m else text.strip())


def _triage_one(key, promote):
    name = promote.get("target")
    file = promote.get("file")
    line = promote.get("line")
    try:
        tcfg = _target_cfg(name)
    except Exception as e:
        return {"error": f"cannot load target {name!r}: {e}"}
    try:
        fb = feedback.load(name)
        system = (_target.build_sys(tcfg)
                  + feedback.exemplars_block(fb) + feedback.lessons_block(fb)
                  + GATE3_ADDENDUM)
        code = _context(tcfg, file, line)
        repo = tcfg["repo"]
        cand = {"id": promote.get("id"), "flagged_class": promote.get("bug_class"),
                "file": file, "line": line,
                "prior_boundary": promote.get("boundary"),
                "prior_reason": promote.get("reason"), "code": code}
        user = (
            "Gate-3 verify this single promoted candidate.\n"
            f"The full target source tree is on disk at: {repo}\n"
            f"The flagged file is {repo}/{file} (line {line}).\n"
            "You have the Read, Grep and Glob tools over that tree — USE THEM to trace "
            "data flow: who calls this code, where the flagged value originates, and "
            "whether any untrusted/cross-privilege source can reach it. Pass that "
            "absolute path to Grep/Glob. Do not guess when you can check.\n\n"
            "CANDIDATE:\n" + json.dumps(cand, ensure_ascii=False))
        res = _run_claude(system, user, add_dir=repo)
    except subprocess.TimeoutExpired:
        return {"error": f"claude timed out after {CLAUDE_TIMEOUT}s"}
    except Exception as e:
        return {"error": str(e)[:400]}
    verdict = str(res.get("verdict", "")).lower()
    return {
        "verdict": verdict,
        "confidence": res.get("confidence"),
        "reasoning": res.get("reasoning"),
        "whitelist": res.get("whitelist"),
        "suggested_disposition": res.get("suggested_disposition"),
        "ran_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "model": CLAUDE_MODEL or "(cli default)",
    }


def _worker():
    while True:
        key = TRIAGE_Q.get()
        try:
            promotes = load_promotes()
            promote = promotes.get(key)
            if not promote:
                continue
            result = _triage_one(key, promote)
            fields = {"claude": result, "triaging": False}
            # escalate survivors to Human Review; leave likely-fp in Inbox.
            if not result.get("error"):
                if result.get("verdict") in ("needs-human", "confirmed"):
                    cur = load_state().get(key, {}).get("status", "new")
                    if cur in ("new",):
                        fields["status"] = "in-review"
            update_entry(key, **fields)
        except Exception as e:
            update_entry(key, claude={"error": str(e)[:400]}, triaging=False)
        finally:
            with _queued_lock:
                _queued.discard(key)
            TRIAGE_Q.task_done()


def enqueue_triage(key):
    with _queued_lock:
        if key in _queued:
            return False
        _queued.add(key)
    update_entry(key, triaging=True)
    TRIAGE_Q.put(key)
    return True


# --------------------------------------------------------------------------- #
# whitelist -> disposition
# --------------------------------------------------------------------------- #
def _disp_id(promote):
    raw = f"{promote.get('target')}-{promote.get('file')}-{promote.get('line')}-{promote.get('bug_class')}"
    slug = re.sub(r"[^A-Za-z0-9]+", "-", raw).strip("-").upper()
    return ("H-DASH-" + slug)[:90]


def whitelist(promote, body):
    name = promote.get("target")
    kind = (body.get("kind") or "instance").lower()
    if kind not in ("instance", "pattern", "reference"):
        return False, f"invalid kind {kind!r}", None
    disp_id = body.get("id") or _disp_id(promote)
    cmd = [sys.executable, "-I", RECORD_DISPOSITION, "--id", disp_id,
           "--kind", kind, "--target", name or "example",
           "--verdict", "false-positive", "--gate", "gate-3"]
    bug_class = body.get("bug_class") or promote.get("bug_class") or ""
    if bug_class:
        cmd += ["--bug-class", bug_class]
    if kind == "instance":
        file = body.get("file") or promote.get("file")
        line = body.get("line") if body.get("line") is not None else promote.get("line")
        if not file or line is None:
            return False, "instance whitelist needs a file and line", None
        cmd += ["--file", str(file), "--line", str(line)]
    elif kind == "pattern":
        if body.get("file_glob"):
            cmd += ["--file-glob", body["file_glob"]]
        if body.get("snippet_regex"):
            cmd += ["--snippet-regex", body["snippet_regex"]]
        for mbc in (body.get("match_bug_class") or ([bug_class] if bug_class else [])):
            cmd += ["--match-bug-class", mbc]
        if not body.get("file_glob") and not body.get("snippet_regex"):
            return False, "pattern whitelist needs file_glob or snippet_regex", None
    if body.get("lesson"):
        cmd += ["--lesson", body["lesson"]]
    if body.get("rationale"):
        cmd += ["--rationale", body["rationale"]]
    if body.get("note"):
        cmd += ["--note", body["note"]]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, cwd=HUNT)
    except Exception as e:
        return False, f"failed to run record_disposition: {e}", None
    if r.returncode == 0:
        return True, "recorded", disp_id
    err = (r.stderr or r.stdout or "").strip()
    if "already exists" in err:
        # already whitelisted earlier — treat as success, keep the loop idempotent
        return True, "already recorded", disp_id
    return False, err[:400] or "record_disposition failed", None


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
def _static(name):
    try:
        return open(os.path.join(HERE, name), "rb").read()
    except OSError:
        return None


_CT = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
       ".css": "text/css; charset=utf-8"}


class Dashboard(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # http.server.HTTPServer.server_bind() calls socket.getfqdn(host) to set
        # server_name — a reverse-DNS lookup that HANGS for many seconds on a LAN IP
        # with no PTR record (socket is bound but listen() hasn't run yet, so the
        # port looks dead). Skip it; set server_name to the host verbatim.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class Handler(BaseHTTPRequestHandler):
    server_version = "vuln-hunt-dashboard"

    # ---- helpers ----
    def _authed(self):
        if not TOKEN:
            return True  # no token configured -> auth disabled (see startup warning)
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(h[6:]).decode("utf-8", "replace")
        except Exception:
            return False
        _, _, pw = raw.partition(":")
        return hmac.compare_digest(pw, TOKEN)

    def _challenge(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="vuln-hunt"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"authentication required\n")

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, body, ct):
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:
            return {}

    def _route_key(self):
        parts = self.path.split("?", 1)[0].split("/")
        # /api/promotes/<encoded-key>/<action>
        if len(parts) >= 5 and parts[1] == "api" and parts[2] == "promotes":
            return urllib.parse.unquote(parts[3]), parts[4]
        return None, None

    # ---- verbs ----
    def do_GET(self):
        if not self._authed():
            return self._challenge()
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            b = _static("index.html")
            return self._send_bytes(b, _CT[".html"]) if b else self._send_json(
                {"error": "index.html missing"}, 500)
        if path in ("/app.js", "/style.css"):
            b = _static(path.lstrip("/"))
            ext = os.path.splitext(path)[1]
            return self._send_bytes(b, _CT[ext]) if b else self._send_json(
                {"error": "not found"}, 404)
        if path == "/api/state":
            return self._send_json(build_state_payload())
        if path.startswith("/api/target/"):
            name = urllib.parse.unquote(path[len("/api/target/"):])
            if name not in list_targets():
                return self._send_json({"error": "unknown target"}, 404)
            return self._send_json(target_detail(name))
        return self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._authed():
            return self._challenge()
        key, action = self._route_key()
        if not key:
            return self._send_json({"error": "not found"}, 404)
        promotes = load_promotes()
        promote = promotes.get(key)
        if not promote:
            return self._send_json({"error": "unknown promote key"}, 404)
        body = self._read_body()

        if action == "triage":
            started = enqueue_triage(key)
            return self._send_json({"ok": True, "queued": started,
                                    "queue_depth": TRIAGE_Q.qsize()})
        if action == "status":
            st = body.get("status")
            if st not in VALID_STATUS:
                return self._send_json({"error": f"status must be one of {sorted(VALID_STATUS)}"}, 400)
            fields = {"status": st}
            if st in ("resolved", "kept"):
                fields["resolved_at"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
            if body.get("note") is not None:
                fields["note"] = body["note"]
            return self._send_json({"ok": True, "entry": update_entry(key, **fields)})
        if action == "restore":
            return self._send_json({"ok": True, "entry": update_entry(key, status="new")})
        if action == "whitelist":
            ok, msg, disp_id = whitelist(promote, body)
            if not ok:
                return self._send_json({"error": msg}, 400)
            entry = update_entry(key, status="whitelisted", whitelist_id=disp_id,
                                 resolved_at=datetime.datetime.now().astimezone().isoformat(timespec="seconds"))
            return self._send_json({"ok": True, "disposition_id": disp_id,
                                    "message": msg, "entry": entry})
        return self._send_json({"error": "unknown action"}, 404)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - - %s\n" % (self.address_string(), fmt % args))


def main():
    if not TOKEN and BIND not in ("127.0.0.1", "localhost", "::1"):
        sys.stderr.write(
            f"\n*** REFUSING to bind {BIND} with no DASHBOARD_TOKEN set. ***\n"
            "Set DASHBOARD_TOKEN in config/.env (the dashboard writes dispositions and\n"
            "invokes the claude CLI — do not expose it unauthenticated). Or bind 127.0.0.1.\n\n")
        sys.exit(1)
    if not TOKEN:
        sys.stderr.write("WARNING: DASHBOARD_TOKEN is empty — auth disabled (localhost only).\n")
    threading.Thread(target=_worker, daemon=True).start()
    httpd = Dashboard((BIND, PORT), Handler)
    sys.stderr.write(
        f"vuln-hunt dashboard on http://{BIND}:{PORT}  "
        f"(claude={'ok' if (CLAUDE_BIN and os.path.exists(CLAUDE_BIN)) else 'MISSING'}, "
        f"auth={'on' if TOKEN else 'off'})\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
