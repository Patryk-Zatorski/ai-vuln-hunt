#!/usr/bin/env python3
"""
DEPRECATED — legacy direct-to-Gemini path. The pipeline now triages through the
OmniRoute gateway (orchestrator/triage_omniroute.py), which pools keys and spreads
load across the Gemini flash family. This runner is kept only for reference/fallback
and needs a raw GEMINI_API_KEY in config/.env (blank by default). Prefer triage_omniroute.py.

Public-lane triage runner. Batches prioritized candidates to Gemini (free tier),
classifies each as promote/reject/needs-context against the omarchy program's
eligibility bar, and checkpoints results so a rate-limit stop is resumable.

PUBLIC LANE ONLY: sends public omarchy source + scanner hits. No PoCs, no secrets.
Run with:  python3 -I orchestrator/triage_gemini.py
"""
import os, sys, json, time, urllib.request, urllib.error, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script dir
import _target, feedback, symbols

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TGT  = _target.load()           # selected by TARGET_JSON env (default omarchy)
FB   = feedback.load(TGT["name"])  # known-FP patterns + few-shot lessons (FEEDBACK=0 to disable)
REPO = TGT["repo"]
TDIR = TGT["out_dir"]
# Symbol index: inline callee defs + callers into each candidate's context so the
# model can judge reachability (SYMBOLS=0 disables; built once, cached by HEAD).
IDX  = symbols.load(REPO, TGT["name"], TGT.get("scan_globs")) \
    if os.environ.get("SYMBOLS", "1") != "0" else None
IN   = os.environ.get("TRIAGE_IN")  or os.path.join(TDIR, "prio.jsonl")
OUT  = os.environ.get("TRIAGE_OUT") or os.path.join(TDIR, "triage-gemini.jsonl")
# Preference order: stable successor, floating alias, then confirmed-working preview.
# Runner falls through on 404 (deprecated) / 503 (demand) to the next one.
MODELS = ["gemini-3.8-flash", "gemini-flash-latest", "gemini-3-flash-preview"]
BATCH = int(os.environ.get("TRIAGE_BATCH", "10"))
CTX   = int(os.environ.get("TRIAGE_CTX", "6"))     # lines of context each side
SLEEP = int(os.environ.get("TRIAGE_SLEEP", "7"))   # stay under ~10 RPM free
MAXRETRY = 5

def load_key():
    for ln in open(os.path.join(HUNT, "config", ".env"), encoding="utf-8", errors="replace"):
        if ln.startswith("GEMINI_API_KEY="):
            return "".join(c for c in ln.split("=",1)[1] if c.isprintable() and not c.isspace())
    sys.exit("no GEMINI_API_KEY in config/.env")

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

SYS = _target.build_sys(TGT) + feedback.exemplars_block(FB) + feedback.lessons_block(FB)

def build_prompt(batch):
    items = []
    for c in batch:
        items.append({
            "id": c["id"], "flagged_class": c["class"], "why_flagged": c["why"],
            "file": c["file"], "line": c["line"],
            "code": ctx_for(c["file"], c["line"]),
        })
    return SYS + "\n\nCANDIDATES:\n" + json.dumps(items, ensure_ascii=False)

_MODEL_STATE = {"i": 0}  # index into MODELS; advances past dead models

def call_gemini(key, prompt):
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
    }).encode()
    for attempt in range(1, MAXRETRY+1):
        model = MODELS[min(_MODEL_STATE["i"], len(MODELS)-1)]
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
        try:
            req = urllib.request.Request(url, data=body, headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = json.load(r)
            txt = data["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(txt)
        except urllib.error.HTTPError as e:
            if e.code == 429:
                wait = min(60, 10*attempt)
                sys.stderr.write(f"  429 on {model}, backoff {wait}s (attempt {attempt})\n"); sys.stderr.flush()
                time.sleep(wait); continue
            if e.code in (404, 503) and _MODEL_STATE["i"] < len(MODELS)-1:
                _MODEL_STATE["i"] += 1
                sys.stderr.write(f"  {model} unavailable ({e.code}); switching to {MODELS[_MODEL_STATE['i']]}\n"); sys.stderr.flush()
                continue
            sys.stderr.write(f"  HTTP {e.code} on {model}: {e.read()[:160]!r}\n"); time.sleep(5*attempt)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError) as e:
            sys.stderr.write(f"  transient on {model}: {type(e).__name__} (attempt {attempt})\n"); time.sleep(5*attempt)
    return None

def main():
    key = load_key()
    cands = []
    for ln in open(IN, encoding="utf-8"):
        c = json.loads(ln); c["id"] = f'{c["file"]}:{c["line"]}:{c["class"]}'; cands.append(c)
    done = set()
    if os.path.exists(OUT):
        for ln in open(OUT, encoding="utf-8"):
            try: done.add(json.loads(ln)["id"])
            except Exception: pass
    todo = [c for c in cands if c["id"] not in done]

    # Feedback loop: auto-reject known false positives before any LLM call;
    # suppressed verdicts are written (source="feedback"), not dropped.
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

    sys.stderr.write(f"total {len(cands)}, done {len(done)}, suppressed {nsupp}, todo {len(todo)}\n")
    sys.stderr.flush()

    incomplete = False
    with open(OUT, "a", encoding="utf-8") as out:
        for i in range(0, len(todo), BATCH):
            batch = todo[i:i+BATCH]
            res = call_gemini(key, build_prompt(batch))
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
            sys.stderr.write(f"batch {i//BATCH+1}/{(len(todo)+BATCH-1)//BATCH} done ({i+len(batch)}/{len(todo)})\n"); sys.stderr.flush()
            time.sleep(SLEEP)
    sys.stderr.write("triage pass complete\n")
    if incomplete:
        # Non-zero exit tells watch-repo.sh the delta was not fully triaged, so it
        # holds the baseline and retries rather than losing the diff.
        sys.exit(2)

if __name__ == "__main__":
    main()
