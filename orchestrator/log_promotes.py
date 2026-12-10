#!/usr/bin/env python3
"""
Append promote verdicts from a triage JSONL into one central, human-readable log
on the Desktop -- so a promote is never missed if a push notification is.

ALL targets append to the SAME file (default ~/Desktop/vuln-hunt-promotes.txt,
override with PROMOTES_FILE). Append-only; a hidden [[key=...]] tag on each entry
dedupes re-runs / watcher outage-resumes. The key includes --origin (which the
callers stamp with the commit/HEAD sha), so the SAME line re-promoting after a
real code change on a NEW commit is logged again, while a resume of the same run
is not.

  python3 -I orchestrator/log_promotes.py --target <name> --triage <file.jsonl> \
          --origin "watch@<sha>"

Never raises into the caller: on any error it prints a warning and exits 0, so it
can't break triage. Call it with `|| true` anyway.
"""
import os, re, sys, json, argparse, datetime


def _xdg_desktop():
    """The XDG desktop dir. On some setups XDG_DESKTOP_DIR is $HOME itself
    (no Desktop folder), so resolve it honestly instead of assuming ~/Desktop."""
    home = os.path.expanduser("~")
    try:
        with open(os.path.join(home, ".config", "user-dirs.dirs"), encoding="utf-8") as f:
            for ln in f:
                ln = ln.strip()
                if ln.startswith("XDG_DESKTOP_DIR="):
                    val = ln.split("=", 1)[1].strip().strip('"')
                    val = val.replace("$HOME", home).replace("${HOME}", home)
                    return os.path.normpath(val) or home
    except OSError:
        pass
    cand = os.path.join(home, "Desktop")
    return cand if os.path.isdir(cand) else home


def _default_file():
    return os.environ.get("PROMOTES_FILE") or os.path.join(
        _xdg_desktop(), "vuln-hunt-promotes.txt"
    )

_HEADER = (
    "# vuln-hunt — PROMOTES across all targets (append-only)\n"
    "# Each entry is an LLM 'promote' = \"a human should look\", NOT a confirmed bug.\n"
    "# Nothing here is a finding until manual gate-3 + a working PoC.\n"
    "# Safe to delete lines you've triaged; the pipeline only appends.\n"
    + "=" * 72 + "\n\n"
)

_KEY_RE = re.compile(r"\[\[key=(.*?)\]\]")

# Structured mirror of the .txt log, consumed by the dashboard. Same dedup key.
# Under db/ so it's gitignored (runtime state, never published).
_STRUCTURED = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "db", "promotes", "promotes.jsonl",
)


def _existing_keys(path):
    try:
        with open(path, encoding="utf-8") as f:
            return set(_KEY_RE.findall(f.read()))
    except OSError:
        return set()


def _structured_keys(path):
    """Keys already present in the structured JSONL mirror."""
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


def _emit_structured(target, origin, promotes, ts, path=None):
    """Append a one-line JSON record per NEW promote to promotes.jsonl.

    Additive mirror of the human-readable .txt log so the dashboard has a clean
    structured feed. Best-effort and self-contained: any failure here is logged
    and swallowed so it can never affect the .txt write or break a watch run."""
    out = path or _STRUCTURED
    try:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        seen = _structured_keys(out)
        n = 0
        with open(out, "a", encoding="utf-8") as f:
            for r in promotes:
                cid = str(r.get("id", ""))
                key = f"{target}::{cid}::{origin}"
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
                    "key": key, "target": target, "id": cid,
                    "file": file, "line": line,
                    "bug_class": r.get("bug_class"), "boundary": r.get("boundary"),
                    "confidence": r.get("confidence"),
                    "reason": (r.get("reason") or "").strip().replace("\n", " "),
                    "origin": origin, "ts": ts,
                }
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                n += 1
        if n:
            sys.stderr.write(f"[log_promotes] +{n} structured promote(s) -> {out}\n")
    except OSError as e:
        sys.stderr.write(f"[log_promotes] cannot write {out}: {e}\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--triage", required=True, help="triage JSONL to scan for promotes")
    ap.add_argument("--origin", default="", help="where it came from, e.g. watch@<sha>")
    ap.add_argument("--file", default=None, help="override output (else PROMOTES_FILE/~Desktop)")
    args = ap.parse_args()

    out = args.file or _default_file()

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

    # Structured mirror for the dashboard (independent of the .txt write below).
    _emit_structured(args.target, args.origin, promotes, ts)

    try:
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        seen = _existing_keys(out)
        new_file = not os.path.exists(out) or os.path.getsize(out) == 0
        appended = 0
        with open(out, "a", encoding="utf-8") as f:
            if new_file:
                f.write(_HEADER)
            for r in promotes:
                cid = str(r.get("id", ""))
                key = f"{args.target}::{cid}::{args.origin}"
                if key in seen:
                    continue
                seen.add(key)
                conf = r.get("confidence")
                conf_s = f"{conf:.2f}" if isinstance(conf, (int, float)) else str(conf)
                f.write(f"[{ts}] {args.target} — PROMOTE (conf {conf_s})  "
                        f"{r.get('bug_class', '?')}\n")
                f.write(f"  where : {cid}\n")
                if args.origin:
                    f.write(f"  origin: {args.origin}\n")
                if r.get("boundary"):
                    f.write(f"  bound : {r.get('boundary')}\n")
                reason = (r.get("reason") or "").strip().replace("\n", " ")
                if reason:
                    f.write(f"  reason: {reason}\n")
                f.write("  => gate-3 this manually; not a finding until verified.\n")
                f.write(f"  [[key={key}]]\n\n")
                appended += 1
        if appended:
            sys.stderr.write(f"[log_promotes] +{appended} promote(s) for {args.target} -> {out}\n")
    except OSError as e:
        sys.stderr.write(f"[log_promotes] cannot write {out}: {e}\n")


if __name__ == "__main__":
    main()
