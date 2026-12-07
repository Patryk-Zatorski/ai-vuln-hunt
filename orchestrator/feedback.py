"""
Hallucination feedback loop. Reads db/hallucinations/dispositions.jsonl and:
  - suppress(cand, fb): auto-reject a candidate that matches a known false-positive
    pattern or an exact prior instance (so it never costs an LLM call).
  - lessons_block(fb): a compact "known false positives" block for the system
    prompt (few-shot negatives).
  - exemplars_block(fb): a compact "confirmed in-scope vulnerabilities" block
    (few-shot POSITIVES) from verdict=="confirmed" records, so the model learns
    what a real boundary-crosser for this target looks like, not just what to reject.

Disabled wholesale with FEEDBACK=0. Matchers are deliberately specific (file-glob
AND snippet-regex AND optional bug_class) and target-scoped so one target's FP
can't suppress another's, and nothing with neither a glob nor a regex can match.
"""
import os, json, re, fnmatch

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE = os.path.join(HUNT, "db", "hallucinations", "dispositions.jsonl")


def enabled():
    return os.environ.get("FEEDBACK", "1").lower() not in ("0", "false", "no", "")


def load(target):
    fb = {"patterns": [], "instances": {}, "lessons": [], "exemplars": []}
    if not enabled() or not os.path.exists(STORE):
        return fb
    seen = set()
    seen_ex = set()
    for ln in open(STORE, encoding="utf-8"):
        ln = ln.strip()
        if not ln:
            continue
        try:
            d = json.loads(ln)
        except Exception:
            continue
        if d.get("target", "*") not in (target, "*"):
            continue
        kind = d.get("kind")
        if kind == "pattern" and d.get("match"):
            m = d["match"]
            try:
                rx = re.compile(m["snippet_regex"]) if m.get("snippet_regex") else None
            except re.error:
                rx = None
            bc = m.get("bug_class")
            if isinstance(bc, str):
                bc = [bc]
            if m.get("file_glob") or rx:   # must have at least one positive signal
                fb["patterns"].append({
                    "id": d["id"], "file_glob": m.get("file_glob"),
                    "rx": rx, "bug_class": bc,
                })
        elif kind == "instance" and d.get("file") and d.get("line") is not None:
            fb["instances"][f'{d["file"]}:{d["line"]}'] = d["id"]
        # Collect lessons from any non-confirmed record that supplies one.
        lesson = d.get("lesson")
        if lesson and d.get("verdict") != "confirmed" and lesson not in seen:
            seen.add(lesson)
            fb["lessons"].append(lesson)
        # A confirmed TRUE positive becomes a few-shot POSITIVE exemplar (promote
        # things that look like this) -- the counterpart to the FP lessons above.
        if d.get("verdict") == "confirmed":
            ex = lesson or d.get("note")
            if ex and ex not in seen_ex:
                seen_ex.add(ex)
                fb["exemplars"].append(ex)
    return fb


def suppress(cand, fb):
    """Return the matching disposition id, or None."""
    key = f'{cand.get("file")}:{cand.get("line")}'
    if key in fb["instances"]:
        return fb["instances"][key]
    text = (cand.get("snippet") or "") + "\n" + (cand.get("why") or "")
    cls = cand.get("class") or cand.get("bug_class")
    f = cand.get("file", "")
    for p in fb["patterns"]:
        if p["file_glob"] and not fnmatch.fnmatch(f, p["file_glob"]):
            continue
        if p["bug_class"] and cls not in p["bug_class"]:
            continue
        if p["rx"] and not p["rx"].search(text):
            continue
        return p["id"]
    return None


def lessons_block(fb, k=8):
    ls = fb.get("lessons", [])[:k]
    if not ls:
        return ""
    body = "\n".join(f"- {x}" for x in ls)
    return ("\n\nKNOWN FALSE POSITIVES for this target (verified by manual gate checks — do NOT\n"
            "promote these; they look like boundary crossings but are not):\n" + body)


def exemplars_block(fb, k=6):
    ex = fb.get("exemplars", [])[:k]
    if not ex:
        return ""
    body = "\n".join(f"- {x}" for x in ex)
    return ("\n\nCONFIRMED IN-SCOPE VULNERABILITIES for this target (verified real boundary\n"
            "crossings — a candidate that genuinely matches one of these SHOULD be promoted,\n"
            "do not reject it as benign; still require the actual code to show the path):\n" + body)
