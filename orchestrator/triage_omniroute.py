#!/usr/bin/env python3
"""
Public-lane triage runner via OmniRoute (OpenAI-compatible gateway).

Unlike triage_gemini.py (native Gemini, hand-managed model fallback), this hands
the single combo model to OmniRoute and lets the gateway spread load across the
Gemini flash family (separate per-model quotas) and the key pool, with its own
429 backoff. We keep only a thin retry for network blips.

PUBLIC LANE ONLY: public target source + scanner hits. No PoCs, no secrets.

Env (config/.env):
  OMNIROUTE_BASE_URL   default http://localhost:20128/v1
  OMNIROUTE_API_KEY    gateway key (oma_...)
  OMNIROUTE_MODEL      combo name/alias, e.g. gemini-fanout  (default: auto/cheap)

Run:  python3 -I orchestrator/triage_omniroute.py
"""
import os, sys, json, time, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script dir
import _target, feedback, symbols

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TGT  = _target.load()           # selected by TARGET_JSON env (default example)
FB   = feedback.load(TGT["name"])  # known-FP patterns + few-shot lessons (FEEDBACK=0 to disable)
REPO = TGT["repo"]
TDIR = TGT["out_dir"]
# Symbol index: inline callee defs + callers into each candidate's context so the
# model can judge reachability (SYMBOLS=0 disables; built once, cached by HEAD).
IDX  = symbols.load(REPO, TGT["name"], TGT.get("scan_globs")) \
    if os.environ.get("SYMBOLS", "1") != "0" else None
# Overridable via env so watch-repo.sh can point a diff run at its own files.
IN   = os.environ.get("TRIAGE_IN")  or os.path.join(TDIR, "prio.jsonl")
OUT  = os.environ.get("TRIAGE_OUT") or os.path.join(TDIR, "triage-omniroute.jsonl")
# Files whose ids count as "already done". Default: the full-sweep gemini output
# (so the standard run doesn't re-triage it). A diff run passes TRIAGE_PRIOR=""
# so changed lines ARE re-triaged even if seen before — the code changed.
_prior_env = os.environ.get("TRIAGE_PRIOR")
if _prior_env is None:
    PRIOR = [os.path.join(TDIR, "triage-gemini.jsonl")]
else:
    PRIOR = [p for p in _prior_env.split(",") if p.strip()]

BATCH = int(os.environ.get("TRIAGE_BATCH", "10"))
CTX   = int(os.environ.get("TRIAGE_CTX", "6"))   # watch-repo.sh raises this for full-hunk TOCTOU context
SLEEP = int(os.environ.get("TRIAGE_SLEEP", "2")) # OmniRoute spreads load; pace tighter than raw Gemini
MAXRETRY = 6
# >0: stop cleanly between batches after this many wall-clock seconds and exit 2
# (resumable), so the caller's systemd run is never SIGKILLed mid-triage and
# always gets to write its report + backlog marker. 0 = no limit (manual sweeps).
DEADLINE = int(os.environ.get("TRIAGE_DEADLINE_SEC", "0"))

SYS = _target.build_sys(TGT) + feedback.exemplars_block(FB) + feedback.lessons_block(FB)


def cfg():
    env = {}
    p = os.path.join(HUNT, "config", ".env")
    for ln in open(p, encoding="utf-8", errors="replace"):
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        env[k.strip()] = "".join(c for c in v if c.isprintable()).strip()
    base = env.get("OMNIROUTE_BASE_URL") or "http://localhost:20128/v1"
    key  = env.get("OMNIROUTE_API_KEY") or ""
    model = env.get("OMNIROUTE_MODEL") or "auto/cheap"
    if not key:
        sys.exit("no OMNIROUTE_API_KEY in config/.env (see config/OMNIROUTE-SETUP.md)")
    return base.rstrip("/"), key, model


def ctx_for(file, line):
    p = os.path.join(REPO, file)
    try:
        lines = open(p, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return ""
    a, b = max(0, line-1-CTX), min(len(lines), line+CTX)
    window = "\n".join(f"{i+1}: {lines[i]}" for i in range(a, b))
    if IDX is not None:
        extra = symbols.enrich(IDX, file, line)
        if extra:
            window += "\n" + extra
    return window


def build_user(batch):
    items = [{
        "id": c["id"], "flagged_class": c["class"], "why_flagged": c["why"],
        "file": c["file"], "line": c["line"], "code": ctx_for(c["file"], c["line"]),
    } for c in batch]
    return "CANDIDATES:\n" + json.dumps(items, ensure_ascii=False)


def _unfence(t):
    t = t.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[-1]
        if t.rstrip().endswith("```"):
            t = t.rstrip()[:-3]
    return t.strip()


def call(base, key, model, user):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYS},
                     {"role": "user", "content": user}],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
    }).encode()
    url = f"{base}/chat/completions"
    for attempt in range(1, MAXRETRY+1):
        try:
            req = urllib.request.Request(url, data=body, headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            })
            with urllib.request.urlopen(req, timeout=120) as r:
                data = json.load(r)
            txt = data["choices"][0]["message"]["content"]
            return json.loads(_unfence(txt))
        except urllib.error.HTTPError as e:
            wait = min(60, 8*attempt)
            sys.stderr.write(f"  HTTP {e.code} (attempt {attempt}) backoff {wait}s: {e.read()[:160]!r}\n")
            sys.stderr.flush(); time.sleep(wait)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError) as e:
            sys.stderr.write(f"  transient {type(e).__name__} (attempt {attempt})\n")
            sys.stderr.flush(); time.sleep(5*attempt)
    return None


def main():
    base, key, model = cfg()
    cands = []
    for ln in open(IN, encoding="utf-8"):
        c = json.loads(ln); c["id"] = f'{c["file"]}:{c["line"]}:{c["class"]}'; cands.append(c)
    done = set()
    for src in PRIOR + [OUT]:
        if os.path.exists(src):
            for ln in open(src, encoding="utf-8"):
                try: done.add(json.loads(ln)["id"])
                except Exception: pass
    todo = [c for c in cands if c["id"] not in done]

    # Feedback loop: auto-reject candidates matching a known false-positive
    # disposition before spending any LLM call. Suppressed verdicts are written
    # (source="feedback") so they are auditable, not silently dropped.
    nsupp = 0
    if todo and (FB["patterns"] or FB["instances"]):
        kept = []
        with open(OUT, "a", encoding="utf-8") as out:
            for c in todo:
                pid = feedback.suppress(c, FB)
                if pid:
                    out.write(json.dumps({
                        "id": c["id"], "file": c["file"], "line": c["line"],
                        "verdict": "reject", "bug_class": c.get("class"),
                        "reason": f"known-FP {pid}", "confidence": 1.0,
                        "source": "feedback",
                    }, ensure_ascii=False) + "\n")
                    nsupp += 1
                else:
                    kept.append(c)
        todo = kept

    sys.stderr.write(f"model={model} total={len(cands)} done={len(done)} "
                     f"suppressed={nsupp} todo={len(todo)}\n")
    sys.stderr.flush()

    incomplete = False
    t0 = time.monotonic()
    with open(OUT, "a", encoding="utf-8") as out:
        for i in range(0, len(todo), BATCH):
            if DEADLINE and time.monotonic() - t0 > DEADLINE:
                sys.stderr.write(f"deadline {DEADLINE}s reached after {i}/{len(todo)} candidate(s); stopping (resumable)\n")
                sys.stderr.flush(); incomplete = True; break
            batch = todo[i:i+BATCH]
            res = call(base, key, model, build_user(batch))
            if res is None:
                sys.stderr.write(f"batch {i//BATCH} FAILED after retries, stopping (resumable)\n")
                incomplete = True; break
            results = res if isinstance(res, list) else (res.get("results", []) if isinstance(res, dict) else [])
            by_id = {r.get("id"): r for r in results if isinstance(r, dict)}
            for c in batch:
                r = by_id.get(c["id"], {"verdict":"needs-context","reason":"no model output","confidence":0})
                r["id"]=c["id"]; r["file"]=c["file"]; r["line"]=c["line"]
                out.write(json.dumps(r, ensure_ascii=False)+"\n")
            out.flush()
            sys.stderr.write(f"batch {i//BATCH+1}/{(len(todo)+BATCH-1)//BATCH} done ({i+len(batch)}/{len(todo)})\n")
            sys.stderr.flush(); time.sleep(SLEEP)
    sys.stderr.write("triage pass complete\n")
    if incomplete:
        # Exit non-zero so the caller (watch-repo.sh) can tell the delta was NOT
        # fully triaged, hold the baseline, and retry next run instead of losing
        # the diff. Partial results are already in OUT (resumable, same-sha dedup).
        sys.exit(2)


if __name__ == "__main__":
    main()
