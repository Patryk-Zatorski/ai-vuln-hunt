#!/usr/bin/env python3
"""
Lightweight, stdlib-only symbol index over a target's clone.

PURPOSE: the triage runners hand the LLM a fixed +-CTX window around a flagged
line. That window can't answer the two questions that decide most verdicts:
  - downward: what does a function CALLED on this line actually do?
  - upward:   who calls the function this line LIVES in (is there an untrusted path)?
This module resolves those symbols from a regex index and lets the runner inline
the callee definitions + caller sites into the context -- with ZERO extra LLM
calls. It is intentionally NOT ctags/LSP accurate: it surfaces candidate
definitions to a model that judges them, not to a compiler. No new dependency,
offline, reproducible -- same philosophy as the local semgrep-rules.

Public API (what the runners use):
  idx = load(repo, target_name, scan_globs)     # cached by git HEAD
  text = enrich(idx, relfile, line)             # "" when nothing resolves
Tunables (env): SYMBOLS=0 disables (runner side); SYM_DEF_LINES (25),
SYM_CALLEES (2), SYM_CALLER_LIMIT (6), SYM_INDEX_MAX_BYTES (1_500_000 per file).
"""
import os, re, json, fnmatch, subprocess

HUNT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEF_LINES    = int(os.environ.get("SYM_DEF_LINES", "25"))
MAX_CALLEES  = int(os.environ.get("SYM_CALLEES", "2"))
MAX_CALLERS  = int(os.environ.get("SYM_CALLER_LIMIT", "6"))
MAX_BYTES    = int(os.environ.get("SYM_INDEX_MAX_BYTES", "1500000"))

# Dirs we never index (mirrors rules/semgrep-scan.sh excludes). Matched against
# any path component so "a/tests/b.py" is skipped.
EXCLUDE_DIRS = {
    "test", "tests", "__tests__", "test-utils", "testing", "example", "examples",
    "demo", "docs", "dist", "build", "out", "node_modules", "vendor",
    ".storybook", "storybook-static", "mock", "mocks", "fixtures", "scripts",
    ".git",
}

# Default extensions when a target exposes no scan_globs.
DEFAULT_EXTS = (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
                ".sh", ".bash", ".go", ".rs")

# Test/story file patterns excluded by name (EXCLUDE_DIRS only covers dirs, but
# e.g. Foo.test.tsx sits beside real code). Keeps triage + enum off test helpers.
_TEST_FILE = re.compile(r"\.(test|spec|stories|e2e)\.", re.I)

# Definition patterns per extension family. Each is (compiled_regex, kind).
# First match on a line wins; group(1) is the symbol name.
def _pats(*pairs):
    return [(re.compile(p), k) for p, k in pairs]

DEF_PATTERNS = {
    "py": _pats(
        (r"^\s*(?:async\s+)?def\s+(\w+)", "func"),
        (r"^\s*class\s+(\w+)", "class"),
    ),
    "js": _pats(
        (r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(\w+)", "func"),
        (r"^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>", "func"),
        (r"^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?function", "func"),
        (r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)", "class"),
        (r"^\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*(\w+)\s*\([^;{]*\)\s*\{", "method"),
    ),
    "sh": _pats(
        (r"^\s*(?:function\s+)?(\w+)\s*\(\)\s*\{", "func"),
        (r"^\s*function\s+(\w+)", "func"),
    ),
    "go": _pats(
        (r"^\s*func\s+(?:\([^)]*\)\s*)?(\w+)", "func"),
        (r"^\s*type\s+(\w+)\s+struct", "type"),
    ),
    "rs": _pats(
        (r"^\s*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)", "func"),
        (r"^\s*(?:pub\s+)?struct\s+(\w+)", "type"),
    ),
}
_EXT_FAMILY = {
    ".py": "py", ".js": "js", ".ts": "js", ".jsx": "js", ".tsx": "js",
    ".mjs": "js", ".cjs": "js", ".sh": "sh", ".bash": "sh", ".go": "go", ".rs": "rs",
}

# Identifiers that look like calls but are language keywords/builtins, never a
# project symbol worth resolving. Keeps enrich() from chasing noise.
_STOP = {
    "if", "for", "while", "switch", "catch", "return", "function", "def", "class",
    "print", "len", "str", "int", "dict", "list", "set", "tuple", "bytes", "bool",
    "type", "isinstance", "super", "range", "open", "format", "new", "typeof",
    "require", "import", "await", "async", "yield", "raise", "throw", "assert",
    "with", "and", "or", "not", "in", "is", "else", "elif", "try", "finally",
    "console", "await", "Promise", "Error", "String", "Number", "Boolean",
    "Array", "Object", "JSON", "Math", "parseInt", "parseFloat", "self",
}

_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _excluded(relpath):
    parts = relpath.replace("\\", "/").split("/")
    return any(p in EXCLUDE_DIRS for p in parts)


def _exts_from_globs(globs):
    exts = set()
    for g in globs or []:
        # "*.py" -> ".py"; bare "py" -> ".py"
        g = g.strip()
        if g.startswith("*."):
            exts.add(g[1:])
        elif g.startswith("."):
            exts.add(g)
        elif "." not in g and g:
            exts.add("." + g)
    return tuple(exts) or DEFAULT_EXTS


class Index:
    """Holds per-file line arrays + a name->definitions map for one clone."""

    def __init__(self, repo):
        self.repo = repo
        self.files = {}          # relfile -> list[str] (lines, no trailing \n)
        self.defs = {}           # name -> list[(relfile, lineno(1-based), kind)]

    # ---- build / serialize ------------------------------------------------
    def add_def(self, name, relfile, lineno, kind):
        self.defs.setdefault(name, []).append((relfile, lineno, kind))

    def to_json(self, head):
        return {"head": head, "repo": self.repo, "files": self.files,
                "defs": {k: v for k, v in self.defs.items()}}

    @classmethod
    def from_json(cls, d):
        idx = cls(d.get("repo", ""))
        idx.files = {k: v for k, v in d.get("files", {}).items()}
        # JSON tuples come back as lists; normalize.
        idx.defs = {k: [tuple(x) for x in v] for k, v in d.get("defs", {}).items()}
        return idx

    # ---- queries ----------------------------------------------------------
    def _family(self, relfile):
        return _EXT_FAMILY.get(os.path.splitext(relfile)[1].lower())

    def definition(self, name):
        """Best (relfile, lineno, snippet) for name, or None."""
        hits = self.defs.get(name)
        if not hits:
            return None
        # Prefer a non-method def (free function/class) if one exists.
        hits = sorted(hits, key=lambda h: 0 if h[2] != "method" else 1)
        relfile, lineno, _kind = hits[0]
        snippet = self._body(relfile, lineno)
        return (relfile, lineno, snippet)

    def _body(self, relfile, lineno):
        lines = self.files.get(relfile)
        if not lines or lineno < 1 or lineno > len(lines):
            return ""
        start = lineno - 1
        fam = self._family(relfile)
        out = [lines[start]]
        if fam == "py":
            base = len(lines[start]) - len(lines[start].lstrip())
            # Phase 1: consume a possibly multi-line signature (a "def(" whose
            # closing ")" and ":" land on a later, un-indented line would
            # otherwise trip the dedent check below). Advance until parens
            # balance and the header line ends with ":".
            i = start
            paren = 0
            while i < len(lines) and len(out) < DEF_LINES:
                ln = lines[i]
                paren += ln.count("(") - ln.count(")")
                if i > start:
                    out.append(ln)
                if paren <= 0 and ln.rstrip().endswith(":"):
                    i += 1
                    break
                i += 1
            # Phase 2: body ends at the first non-blank line dedented to <= base.
            while i < len(lines) and len(out) < DEF_LINES:
                ln = lines[i]
                if ln.strip() and (len(ln) - len(ln.lstrip())) <= base:
                    break
                out.append(ln); i += 1
        else:
            # Brace balance for C-family / go / rust / shell.
            depth = lines[start].count("{") - lines[start].count("}")
            i = start + 1
            seen_brace = "{" in lines[start]
            while i < len(lines) and len(out) < DEF_LINES:
                ln = lines[i]
                out.append(ln)
                depth += ln.count("{") - ln.count("}")
                if "{" in ln:
                    seen_brace = True
                if seen_brace and depth <= 0:
                    break
                i += 1
        return "\n".join(out)

    def enclosing_def(self, relfile, line):
        """Nearest def name at or above `line` in relfile, or None."""
        lines = self.files.get(relfile)
        fam = self._family(relfile)
        if not lines or not fam:
            return None
        pats = DEF_PATTERNS.get(fam, [])
        for i in range(min(line, len(lines)) - 1, -1, -1):
            for rx, _k in pats:
                m = rx.match(lines[i])
                if m:
                    return m.group(1)
        return None

    def callers(self, name, exclude_file=None, exclude_line=None):
        """Up to MAX_CALLERS (relfile, lineno, stripped_line) that call name()."""
        rx = re.compile(r"\b" + re.escape(name) + r"\s*\(")
        out = []
        for relfile, lines in self.files.items():
            for i, ln in enumerate(lines):
                if exclude_file == relfile and exclude_line == i + 1:
                    continue
                if rx.search(ln):
                    # Skip the definition site itself.
                    fam = self._family(relfile)
                    if fam and any(p.match(ln) for p, _ in DEF_PATTERNS.get(fam, [])):
                        continue
                    out.append((relfile, i + 1, ln.strip()[:160]))
                    if len(out) >= MAX_CALLERS:
                        return out
        return out


def callees_on_line(text):
    """Project-symbol-looking call names on a line, de-duped, order preserved."""
    seen, out = set(), []
    for m in _CALL_RE.finditer(text or ""):
        n = m.group(1)
        if n in _STOP or n in seen or len(n) <= 2:
            continue
        seen.add(n); out.append(n)
    return out


# -------------------------------------------------------------------------
# Build + cache
# -------------------------------------------------------------------------
def _git_head(repo):
    try:
        return subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10
                              ).stdout.strip() or None
    except Exception:
        return None


def build(repo, scan_globs):
    """Walk the clone and index definitions + line arrays."""
    exts = _exts_from_globs(scan_globs)
    idx = Index(repo)
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
        for fn in files:
            if not fn.lower().endswith(exts):
                continue
            if _TEST_FILE.search(fn) or fn.endswith(".d.ts"):
                continue  # declaration files are type stubs, no implementation
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, repo)
            if _excluded(rel):
                continue
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    continue
                lines = open(full, encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            idx.files[rel] = lines
            fam = _EXT_FAMILY.get(os.path.splitext(rel)[1].lower())
            pats = DEF_PATTERNS.get(fam, [])
            for i, ln in enumerate(lines):
                for rx, kind in pats:
                    m = rx.match(ln)
                    if m:
                        idx.add_def(m.group(1), rel, i + 1, kind)
                        break
    return idx


def load(repo, target_name, scan_globs):
    """Return an Index, served from out/<name>/symindex.json when HEAD matches."""
    head = _git_head(repo)
    cache = os.path.join(HUNT, "out", target_name, "symindex.json")
    if head and os.path.exists(cache):
        try:
            d = json.load(open(cache, encoding="utf-8"))
            if d.get("head") == head and d.get("repo") == repo:
                return Index.from_json(d)
        except Exception:
            pass
    idx = build(repo, scan_globs)
    if head:
        try:
            os.makedirs(os.path.dirname(cache), exist_ok=True)
            json.dump(idx.to_json(head), open(cache, "w", encoding="utf-8"))
        except OSError:
            pass
    return idx


# -------------------------------------------------------------------------
# The one function the runners call
# -------------------------------------------------------------------------
def enrich(idx, relfile, line):
    """Compact reachability appendix for a flagged (relfile, line), or ""."""
    if idx is None:
        return ""
    try:
        lines = idx.files.get(relfile)
        if not lines or line < 1 or line > len(lines):
            return ""
        flagged = lines[line - 1]
        blocks = []

        # Downward: definitions of functions called on the flagged line.
        n_defs = 0
        for name in callees_on_line(flagged):
            if n_defs >= MAX_CALLEES:
                break
            d = idx.definition(name)
            if not d:
                continue
            df, dl, snip = d
            if df == relfile and dl == line:   # the line defining itself
                continue
            blocks.append(f"# callee def  {df}:{dl}\n{snip}")
            n_defs += 1

        # Upward: who calls the function this line lives in.
        enc = idx.enclosing_def(relfile, line)
        if enc:
            cs = idx.callers(enc, exclude_file=relfile)
            # drop self-recursive hits inside the same function body is fine to keep
            if cs:
                head = f"# callers of {enc} ({len(cs)}{'+' if len(cs) >= MAX_CALLERS else ''}):"
                body = "\n".join(f"#   {f}:{l}  {t}" for f, l, t in cs)
                blocks.append(head + "\n" + body)

        if not blocks:
            return ""
        return "# --- reachability (local index) ---\n" + "\n".join(blocks)
    except Exception:
        return ""   # enrichment must never break triage
