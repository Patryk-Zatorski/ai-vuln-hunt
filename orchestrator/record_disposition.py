#!/usr/bin/env python3
"""
Append a validated disposition to db/hallucinations/dispositions.jsonl, so a new
gate verdict feeds the triage feedback loop. Append-only; refuses a duplicate id.

Examples:
  # suppress a whole false-positive pattern:
  python3 -I orchestrator/record_disposition.py --id H-FOO --kind pattern \
      --target omarchy --file-glob 'migrations/*' --snippet-regex 'OMARCHY_[A-Z_]+' \
      --match-bug-class priv-sudo --match-bug-class path-hijack \
      --lesson '...' --rationale '...'

  # suppress one exact candidate:
  python3 -I orchestrator/record_disposition.py --id H-BAR --kind instance \
      --target omarchy --file bin/foo --line 42 --lesson '...'
"""
import os, sys, json, argparse, datetime, re

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE = os.path.join(HUNT, "db", "hallucinations", "dispositions.jsonl")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", required=True)
    ap.add_argument("--kind", required=True, choices=["pattern", "instance", "reference"])
    ap.add_argument("--target", default="omarchy")
    ap.add_argument("--verdict", default="false-positive",
                    choices=["false-positive", "confirmed", "clean"])
    ap.add_argument("--gate", default="")
    ap.add_argument("--bug-class", default="")
    ap.add_argument("--file-glob")
    ap.add_argument("--snippet-regex")
    ap.add_argument("--match-bug-class", action="append")
    ap.add_argument("--file")
    ap.add_argument("--line", type=int)
    ap.add_argument("--lesson")
    ap.add_argument("--rationale")
    ap.add_argument("--note")
    a = ap.parse_args()

    rec = {"id": a.id, "kind": a.kind, "target": a.target, "verdict": a.verdict,
           "date": datetime.date.today().isoformat()}
    if a.gate:
        rec["gate"] = a.gate
    if a.bug_class:
        rec["bug_class"] = a.bug_class

    if a.kind == "pattern":
        if not (a.file_glob or a.snippet_regex):
            sys.exit("pattern needs --file-glob or --snippet-regex")
        m = {}
        if a.file_glob:
            m["file_glob"] = a.file_glob
        if a.snippet_regex:
            try:
                re.compile(a.snippet_regex)
            except re.error as e:
                sys.exit(f"bad --snippet-regex: {e}")
            m["snippet_regex"] = a.snippet_regex
        if a.match_bug_class:
            m["bug_class"] = a.match_bug_class
        rec["match"] = m
    elif a.kind == "instance":
        if not (a.file and a.line is not None):
            sys.exit("instance needs --file and --line")
        rec["file"] = a.file
        rec["line"] = a.line

    for k, v in (("lesson", a.lesson), ("rationale", a.rationale), ("note", a.note)):
        if v:
            rec[k] = v

    if os.path.exists(STORE):
        for ln in open(STORE, encoding="utf-8"):
            try:
                if json.loads(ln).get("id") == a.id:
                    sys.exit(f"id {a.id} already exists in {STORE}")
            except json.JSONDecodeError:
                pass

    with open(STORE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print("recorded:", json.dumps(rec, ensure_ascii=False))


if __name__ == "__main__":
    main()
