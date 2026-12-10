#!/usr/bin/env python3
"""
Append promote verdicts from a triage JSONL into the central structured promote
store, db/promotes/promotes.jsonl -- the feed the dashboard reads.

ALL targets append to the SAME file. Append-only; the dedup key
`<target>::<id>::<origin>` skips re-runs / watcher outage-resumes. Callers stamp
--origin with the commit/HEAD sha, so the SAME line re-promoting after a real code
change on a NEW commit is logged again, while a resume of the same run is not.

  python3 -I orchestrator/log_promotes.py --target <name> --triage <file.jsonl> \
          --origin "watch@<sha>"

Never raises into the caller: on any error it prints a warning and exits 0, so it
can't break triage. Call it with `|| true` anyway.
"""
import os, sys, json, argparse, datetime

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE = os.path.join(HUNT, "db", "promotes", "promotes.jsonl")


def _existing_keys(path):
    keys = set()
    try:
        with open(path, encoding="utf-8") as f:
            for ln in f:
                try:
                    k = json.loads(ln).get("key")
                except json.JSONDecodeError:
                    continue
                if k:
                    keys.add(k)
    except OSError:
        pass
    return keys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--triage", required=True, help="triage JSONL to scan for promotes")
    ap.add_argument("--origin", default="", help="where it came from, e.g. watch@<sha>")
    ap.add_argument("--file", default=None, help="override output path (default db/promotes/promotes.jsonl)")
    args = ap.parse_args()

    out = args.file or STORE

    try:
        rows = []
        with open(args.triage, encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    rows.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
    except OSError as e:
        sys.stderr.write(f"[log_promotes] cannot read {args.triage}: {e}\n")
        return

    promotes = [r for r in rows if r.get("verdict") == "promote"]
    if not promotes:
        return

    ts = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")

    try:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        seen = _existing_keys(out)
        appended = 0
        with open(out, "a", encoding="utf-8") as f:
            for r in promotes:
                cid = str(r.get("id", ""))
                key = f"{args.target}::{cid}::{args.origin}"
                if key in seen:
                    continue
                seen.add(key)
                # id convention is "file:line:class"; fall back to explicit fields.
                file = r.get("file")
                line = r.get("line")
                if (file is None or line is None) and cid.count(":") >= 2:
                    f0, l0, _c0 = cid.rsplit(":", 2)
                    file = file if file is not None else f0
                    if line is None:
                        try:
                            line = int(l0)
                        except ValueError:
                            line = None
                rec = {
                    "key": key, "target": args.target, "id": cid,
                    "file": file, "line": line,
                    "bug_class": r.get("bug_class"), "boundary": r.get("boundary"),
                    "confidence": r.get("confidence"),
                    "reason": (r.get("reason") or "").strip().replace("\n", " "),
                    "origin": args.origin, "ts": ts,
                }
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                appended += 1
        if appended:
            sys.stderr.write(f"[log_promotes] +{appended} promote(s) for {args.target} -> {out}\n")
    except OSError as e:
        sys.stderr.write(f"[log_promotes] cannot write {out}: {e}\n")


if __name__ == "__main__":
    main()
