#!/usr/bin/env python3
"""
Entry-point (attack-surface) enumeration -- coverage #2.

The grep/semgrep sweep (rules/*) finds SINKS: dangerous operations. This finds
SOURCES: the trust-boundary points where untrusted or privileged input first
ENTERS the target. It emits them as candidates in the SAME JSONL contract
({class, why, file, line, snippet}) so the existing triage runners -- with the
symbol-index reachability block (orchestrator/symbols.py) tracing what each entry
point calls -- can judge "can tainted/privileged input reach a dangerous
operation FROM here?". Sources + sinks together catch source->sink paths that
neither finds alone, and classes with no grep signature (authz, logic,
cross-file deserialization).

Profile-aware (target rule_profile):
  web / python  code trust boundaries -- response/payload deserializers,
                signature & webhook verifiers, crypto (decrypt/sign/derive),
                central request/response handlers. Generated model boilerplate
                (objects/ from_json x150) is demoted so it can't flood.
  shell         privilege boundaries -- NOPASSWD sudoers + whitelisted commands,
                root systemd ExecStart, udev RUN+=, polkit actions, setuid/pkexec.

Writes out/<name>/entrypoints.jsonl.  Run: python3 -I orchestrator/entrypoints.py
(TARGET_JSON env selects the target; default omarchy).
"""
import os, re, sys, json, glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops script dir
import _target, symbols

# --- code entry-point classifiers (matched case-insensitively on symbol name) --
# Order = priority; the first that matches wins (most security-relevant first).
CODE_KINDS = [
    ("signature-verify",
     r"(verify|validate|check).*(sig|signature|hmac|mac|token|webhook|cert)"
     r"|verify_and_parse|check_signature"
     r"|verify_?access|access_?proof"),   # authz/access-proof gates (verifyAccess)
    ("crypto",
     r"(^|_)(decrypt|encrypt|sign|signing|unwrap|unseal|seal)(_|$)"
     r"|derive_?key|derive_|kdf|pbkdf|hkdf|should_sign"),
    ("webhook", r"webhook"),
    ("untrusted-parse",
     r"from_?json|from_?dict|deserialize|unmarshal|^parse|_parse$|parse_"
     r"|^decode|_decode$|^loads?$|read_response|parse_response|get_decoded"),
    ("request-handler",
     r"execute_?graphql|execute_.*request|send_request|do_request|_request$"
     r"|handle_.*request|handle_.*event|dispatch"),
]
CODE_KINDS = [(k, re.compile(p, re.I)) for k, p in CODE_KINDS]


def _snake(name):
    """camelCase/PascalCase -> snake so the (^|_)verb(_|$) boundaries in CODE_KINDS
    fire on JS/TS/Go names too (decryptOverrides -> decrypt_overrides). snake_case
    names normalize to themselves, so Python classification is unchanged."""
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)      # camel hump: aB -> a_B
    s = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", s)        # acronym end: HTTPServer
    return s.lower()

# Generated-model dirs: a per-object from_json x150 is boilerplate, not surface.
_GENERATED = re.compile(r"(^|/)(objects|generated|models|schema)(/|$)", re.I)

WHY = {
    "signature-verify": "ENTRY POINT (signature/webhook verification) -- the SDK's "
        "trust boundary for authenticity. Check for timing-unsafe compares, a "
        "bypass when the header/field is missing/empty, wrong-key or algorithm "
        "confusion, or parsing attacker data before verifying.",
    "crypto": "ENTRY POINT (crypto) -- decrypt/sign/derive on data that may be "
        "server- or network-controlled. Check nonce/IV reuse, missing "
        "authentication (unauthenticated CBC), key/secret leakage, or a padding "
        "oracle, AND whether the ciphertext/key actually comes from an attacker.",
    "webhook": "ENTRY POINT (webhook/event handler) -- processes an inbound "
        "server->SDK payload. Trace whether a tainted field reaches exec/eval, "
        "insecure deserialization, a path/SQL sink, or a signature-less action.",
    "untrusted-parse": "ENTRY POINT (untrusted deserialize/parse) -- turns raw "
        "server/network bytes into objects. Trace whether a tainted field reaches "
        "a dangerous sink (pickle/yaml.load/eval, path traversal, SSRF, SQL).",
    "request-handler": "ENTRY POINT (request/response handler) -- central path for "
        "server responses. Trace whether an unvalidated response field flows into "
        "a dangerous operation or is trusted for an auth/signing decision.",
    # shell
    "priv-sudo": "ENTRY POINT (passwordless sudo) -- a NOPASSWD grant or a command "
        "it whitelists. Any unprivileged->root crossing here (arg/env/path "
        "injection, user-supplied path, symlink) is high value.",
    "root-service": "ENTRY POINT (system service ExecStart) -- runs with service "
        "privilege. Check whether unprivileged input (args, files it reads, env) "
        "reaches it and crosses a boundary.",
    "udev-run": "ENTRY POINT (udev RUN+=) -- runs as root on device events; "
        "attacker-pluggable devices can be a trigger. Check the invoked command.",
    "polkit": "ENTRY POINT (polkit action/rule) -- a privilege-escalation gate. "
        "Check the action's allow rules and the helper it authorizes.",
    "setuid": "ENTRY POINT (setuid/pkexec) -- elevated binary. Check argument and "
        "environment handling.",
    "untrusted-ingest": "ENTRY POINT (untrusted-content ingest / CWE-829) -- remote or "
        "THIRD-PARTY content ENTERS here (git clone/pull, a download into a "
        "config/theme/plugin/webapp dir, an archive extract, an editor-extension "
        "install) and is later loaded or executed by a trusted loader (shell source, "
        "lua require/dofile, a terminal config include, an editor) at the USER's own "
        "privilege. This crosses a trust boundary WITHOUT any elevation -- on a "
        "single-user desktop that IS the security model. Trace whether an "
        "attacker-authored repo/URL can place files that a loader then runs; promote "
        "if so. CVE-2026-108913 (theme-install RCE) is the accepted precedent. Do NOT "
        "reject merely because the user chose to install it -- user-interaction lowers "
        "severity, it does not remove the boundary.",
}

# Per-kind caps so a mechanical cluster can't drown the real surface.
CAPS = {"untrusted-parse": 40, "request-handler": 30}


def _snippet(idx, relfile, line):
    lines = idx.files.get(relfile) or []
    return lines[line - 1].strip()[:300] if 0 < line <= len(lines) else ""


def code_entrypoints(idx):
    """Classify indexed definitions into trust-boundary entry points."""
    out, counts = [], {}
    # Deterministic order: by file then line.
    items = []
    for name, hits in idx.defs.items():
        for relfile, line, defkind in hits:
            items.append((relfile, line, name, defkind))
    items.sort(key=lambda t: (t[0], t[1]))

    for relfile, line, name, defkind in items:
        kind = None
        norm = _snake(name)
        for k, rx in CODE_KINDS:
            if rx.search(norm):
                kind = k
                break
        if not kind:
            continue
        # Demote generated-model boilerplate: skip per-object parsers, they are
        # structurally identical generated code (the central handler covers them).
        if kind == "untrusted-parse" and _GENERATED.search(relfile):
            continue
        cap = CAPS.get(kind)
        if cap is not None and counts.get(kind, 0) >= cap:
            continue
        counts[kind] = counts.get(kind, 0) + 1
        out.append({
            "class": f"entrypoint:{kind}",
            "why": WHY[kind] + f" [symbol: {name}()]",
            "file": relfile, "line": line,
            "snippet": _snippet(idx, relfile, line),
        })
    return out


# --------------------------- shell / infra -----------------------------------
# (relpath glob, line regex, kind). These are PRIVILEGE boundaries only -- places
# that run with MORE privilege than their trigger. A plain `sudo foo` in a script
# the user runs is NOT one (no elevation beyond what the user already has), so it
# is deliberately excluded to avoid a 1800x flood of the known migration cluster.
SHELL_RULES = [
    ("**/*", re.compile(r"\bNOPASSWD\b"), "priv-sudo"),           # sudoers grants
    ("**/*", re.compile(r"(tee|>>?|install)\b[^\n]*/etc/sudoers"), "priv-sudo"),  # installs a grant
    ("**/*.service", re.compile(r"^\s*ExecStart(Pre|Post)?="), "root-service"),
    ("**/*.rules", re.compile(r"\bRUN\s*[+]?="), "udev-run"),
    ("**/*.policy", re.compile(r"<action id="), "polkit"),
    ("**/*.rules", re.compile(r"polkit\.|action\.id"), "polkit"),
    ("**/*", re.compile(r"chmod\s+[ug]?\+s|chmod\s+[0-7]*[4567][0-7]{3}|\bsetuid\b|\bpkexec\b"), "setuid"),
]
# PROVENANCE boundaries: where REMOTE / THIRD-PARTY content ENTERS the system and
# is later made active (loaded, executed, installed). Unlike SHELL_RULES above,
# these cross a trust boundary WITHOUT privilege elevation -- on a single-user
# desktop that IS the security model (a theme/plugin/webapp from an attacker's URL
# running as the user). CVE-2026-108913 (theme-install RCE) is the accepted
# precedent. Paired with the `untrusted-content` sink class in rules/bugclass-grep.sh
# (§7): this is the SOURCE, that is the loader SINK; triage ties them by reachability.
PROVENANCE_RULES = [
    ("**/*", re.compile(r"\b(git|gh)\s+(clone|pull|fetch|remote\s+add|repo\s+clone)\b"), "untrusted-ingest"),
    ("**/*", re.compile(r"(curl|wget)\b[^\n]*(\$HOME/\.config|/\.config/|/themes?/|/plugins?/|/webapps?/|current/)"), "untrusted-ingest"),
    ("**/*", re.compile(r"\b(tar|bsdtar|unzip|7z)\b[^\n]*(\$HOME/\.config|/\.config/|/themes?/|/plugins?/|current/)"), "untrusted-ingest"),
    ("**/*", re.compile(r"--install-extension\b"), "untrusted-ingest"),
]
# Skip tests, VCS, and documentation (a `pkexec` in AGENTS.md is not a boundary).
_SHELL_EXCL = re.compile(
    r"(^|/)(test|tests|spec|\.git|docs?)(/|$)"
    r"|\.(md|markdown|txt|rst|adoc)$"
    r"|(^|/)(README|AGENTS|LICENSE|CHANGELOG|CONTRIBUTING)", re.I)
SHELL_CAP = 80  # per kind; a flood means "grep this class yourself", not 1000 LLM calls


def shell_entrypoints(repo):
    seen, counts, out = set(), {}, []
    for pat, rx, kind in SHELL_RULES + PROVENANCE_RULES:
        for full in sorted(glob.glob(os.path.join(repo, pat), recursive=True)):
            if not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, repo)
            if _SHELL_EXCL.search(rel):
                continue
            try:
                lines = open(full, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for i, ln in enumerate(lines):
                if not rx.search(ln):
                    continue
                key = (rel, i + 1, kind)
                if key in seen:
                    continue
                if counts.get(kind, 0) >= SHELL_CAP:
                    continue
                seen.add(key)
                counts[kind] = counts.get(kind, 0) + 1
                out.append({
                    "class": f"entrypoint:{kind}",
                    "why": WHY[kind],
                    "file": rel, "line": i + 1,
                    "snippet": ln.strip()[:300],
                })
    return out


def _changed_set(path):
    """Relpaths from a changed-files list (for the diff-watcher's scoped mode)."""
    try:
        return {ln.strip() for ln in open(path, encoding="utf-8") if ln.strip()}
    except OSError:
        return set()


def main():
    tgt = _target.load()
    repo, name, prof = tgt["repo"], tgt["name"], tgt["rule_profile"]
    # EP_OUT / EP_CHANGED let watch-repo.sh scope enumeration to a delta without
    # clobbering the full-repo out/<name>/entrypoints.jsonl.
    out_path = os.environ.get("EP_OUT") or os.path.join(tgt["out_dir"], "entrypoints.jsonl")
    changed = _changed_set(os.environ["EP_CHANGED"]) if os.environ.get("EP_CHANGED") else None
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    if prof in ("web", "python"):
        idx = symbols.load(repo, name, tgt.get("scan_globs"))
        cands = code_entrypoints(idx)
    else:  # shell / infra and any unknown profile
        cands = shell_entrypoints(repo)

    if changed is not None:
        # Keep only entry points DEFINED in a changed file (new/modified surface).
        cands = [c for c in cands if c["file"] in changed]

    with open(out_path, "w", encoding="utf-8") as f:
        for c in cands:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    by_kind = {}
    for c in cands:
        by_kind[c["class"]] = by_kind.get(c["class"], 0) + 1
    sys.stderr.write(f"[entrypoints:{name}] profile={prof} total={len(cands)} "
                     + " ".join(f"{k}={v}" for k, v in sorted(by_kind.items())) + "\n")
    sys.stderr.write(f"[entrypoints:{name}] -> {out_path}\n")


if __name__ == "__main__":
    main()
