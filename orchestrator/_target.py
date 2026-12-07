"""
Shared target loader for the triage runners. Reads a target config
(targets/<name>.json, selected by the TARGET_JSON env var; default example) and
renders the triage system prompt from a generic template + the target's scope.

Imported by triage_omniroute.py / triage_gemini.py. Those run under `python3 -I`,
which drops the script dir from sys.path, so each inserts its own dir before
importing this module.
"""
import os, json

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Placeholders are {{DOUBLE_BRACED}} so they don't collide with the literal JSON
# braces in the prompt (we substitute by .replace, not str.format).
TEMPLATE = """You are a security triage assistant for a bug-bounty program whose ONLY in-scope
asset is the source repo {{ASSET}} ({{LANG}}).

{{ELIGIBILITY}}

Bug classes to weigh (not exhaustive): command/eval injection; download-then-exec
without integrity check; PATH/env hijack into a privileged context; arbitrary
root file write; and TOCTOU / symlink races — a check (test -e/-w, stat, [[ -f ]])
and a later USE (cat, >, rm, install, source) on the SAME path where the path is
predictable or attacker-swappable (symlink) between the two, especially when the
use runs as root. Judge the race across the WHOLE snippet, not one line; if you
only see the check or only the use, say needs-context.

For each candidate return a verdict:
- "promote": plausibly crosses a boundary; worth manual PoC. Be selective.
- "needs-context": can't tell without tracing data flow / caller privilege.
- "reject": clearly no boundary crossing, benign idiom, out-of-scope class, or FP.

A candidate whose flagged_class starts with `entrypoint:` is an ATTACK-SURFACE
SOURCE (a trust/privilege boundary), not a sink. For these, judge whether
untrusted or privileged input entering here can REACH a dangerous operation:
use the reachability block to trace the callees. promote only if a plausible
source->sink path exists; reject if the input is trusted/self-owned or the path
dead-ends; needs-context if the downstream isn't shown.

A candidate's `code` may carry a trailing `# --- reachability (local index) ---`
block: definitions of functions it calls (callee def) and the sites that call the
function it lives in (callers). Use it to judge whether untrusted input can
actually REACH this line — if the only callers pass the program's own/trusted
data, or the sink is gated to a legacy/unreachable branch, lean reject. If the
block is absent or the path still isn't shown, say needs-context rather than guess.

Return STRICT JSON: {"results":[{"id","verdict","bug_class","boundary","reason","confidence"}]}
confidence is 0.0-1.0. reason <= 30 words. Judge only what the code shows."""


def load(path=None):
    path = path or os.environ.get("TARGET_JSON") or os.path.join(HUNT, "targets", "example.json")
    with open(path, encoding="utf-8") as f:
        t = json.load(f)
    name = t["name"]
    return {
        "name": name,
        "repo": os.path.expanduser(t["clone_dir"]),  # expand a leading ~ (no username in configs)
        "asset": t.get("program", {}).get("asset", name),
        "lang_hint": t.get("lang_hint", ""),
        "eligibility_bar": t["eligibility_bar"],
        "scan_globs": t.get("scan_globs", []),
        "rule_profile": t.get("rule_profile", "shell"),
        "out_dir": os.path.join(HUNT, "out", name),
    }


def build_sys(cfg):
    return (TEMPLATE
            .replace("{{ASSET}}", cfg["asset"])
            .replace("{{LANG}}", cfg["lang_hint"])
            .replace("{{ELIGIBILITY}}", cfg["eligibility_bar"]))
