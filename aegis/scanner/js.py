"""JavaScript on the server (Node.js: Express, Koa, Fastify, Hono, Next.js API routes): find and fix.

The file is read by a small JavaScript lexer (strings, template literals with `${}` inside, regular
expressions, comments), and request data is followed inside the file: `req.query/body/params/cookies/
headers`, Koa's `ctx`, Hono's `c.req`, `searchParams.get()`, `formData.get()`, AWS Lambda's `event`, and
variables assigned or destructured from them, until a sanitizer that suits the sink.

Fixed automatically; each fix is checked with `node --check`, a re-scan (the hole is gone, nothing new
appeared) and the project's tests when given:
  JS-SQLI   request data in SQL text      -> placeholders and a parameter list (`?` for mysql, mysql2,
                                              sqlite3, knex; `$1` for pg, postgres.js, Prisma's Unsafe calls)
  JS-CMDI   request data in exec()        -> execFile(program, [arguments]): no shell
  JS-XSS    request data sent as HTML     -> an HTML-escaping helper around each value
  JS-PATH   request data in a file path   -> basename() of the request part
  JS-NOSQL  request data as a Mongo value -> objects turned to text, so {"$ne": null} stops working
  JS-CODE   eval(request data)            -> JSON.parse(...)
Reported with advice, never patched: SQL whose request part is a table or column name, shell features in
commands, new Function / vm, server-side requests to addresses from the request (SSRF), open redirects.
"""
from __future__ import annotations

import bisect
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Escalation, Finding, Patch

RULES = {
    "JS-SQLI": ("SQL injection", "CWE-89", "high"),
    "JS-CMDI": ("Command injection", "CWE-78", "critical"),
    "JS-XSS": ("Cross-site scripting", "CWE-79", "medium"),
    "JS-PATH": ("Path traversal", "CWE-22", "high"),
    "JS-NOSQL": ("NoSQL injection", "CWE-943", "high"),
    "JS-CODE": ("Code injection", "CWE-95", "critical"),
    "JS-SSRF": ("Server-side request forgery", "CWE-918", "high"),
    "JS-REDIRECT": ("Open redirect", "CWE-601", "medium"),
}
ADVICE = {
    "JS-SSRF": "Allow only known hosts: parse the URL and compare its host with an allow-list before fetching.",
    "JS-REDIRECT": "Redirect only to your own paths (start with '/' and not '//') or to an allow-list of hosts.",
    "JS-CODE": "Never run request data as code: parse it with JSON.parse or choose among fixed functions.",
    "JS-SQLI": "Use placeholders and a parameter list; take table and column names only from an allow-list.",
    "JS-CMDI": "Use execFile with an argument list, without a shell; allow-list what the user may choose.",
    "JS-NOSQL": "Turn request values into strings or numbers before they reach a query; never pass req.body whole.",
}
SKIP_DIRS = {"node_modules", "dist", "build", ".next", ".nuxt", "out", "coverage", "vendor", "bower_components",
             "public", "static", "assets", ".git", ".svelte-kit"}
EXTENSIONS = (".js", ".mjs", ".cjs")

SOURCE_RX = re.compile(
    r"^(?:req|request)(?:\?\.|\.)(?:query|body|params|cookies|signedCookies|headers|files?)\b"
    r"|^ctx(?:\.request)?\.(?:query|params|body|cookies)\b"
    r"|^c\.req\.(?:query|queries|param|json|parseBody|formData|header)\b"
    r"|^event\.(?:queryStringParameters|pathParameters|body|headers)\b"
    r"|\.searchParams\.get\(|^(?:formData|form|fd)\.get\(")
SQL_RX = re.compile(r"(?is)\bselect\b.*\bfrom\b|\binsert\s+into\b|\bupdate\b.+\bset\b|\bdelete\s+from\b")
IDENT_BEFORE_RX = re.compile(r"(?is)(?:order\s+by|group\s+by|from|join|into|update|table|limit\s+\d+\s*,)\s*[`\"]?$")
SHELL_RX = re.compile(r"[|;&<>$`\"'\\(){}*?~\n]")
SANITIZERS = {
    "sql": {"parseInt", "parseFloat", "Number", "escape", "escapeId", "format", "literal", "ident"},
    "xss": {"parseInt", "parseFloat", "Number", "escape", "escapeHtml", "encode", "encodeURIComponent",
            "sanitize", "sanitizeHtml", "purify", "__aegisEscapeHtml", "JSON"},
    "cmd": {"parseInt", "parseFloat", "Number", "quote", "escapeShellArg", "shellEscape"},
    "path": {"parseInt", "Number", "basename", "__aegisBasename"},
    "nosql": {"parseInt", "parseFloat", "Number", "String", "Boolean", "__aegisNoOperators", "sanitize",
              "mongoSanitize", "ObjectId", "toString"},
    "code": {"parseInt", "Number"},
    "url": {"parseInt", "Number"},
}
REGEX_AFTER = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "instanceof",
               "yield", "await"}
PUNCT = sorted([">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==", "!=", "<=",
                ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<",
                ">>"], key=len, reverse=True)
CONTINUES = {"+", "-", "*", "/", "%", "=", "(", "[", "{", ",", ".", "?.", "?", ":", "&&", "||", "??", "=>", "==",
             "===", "!=", "!==", "<", ">", "<=", ">=", "+=", "-=", "in", "instanceof", "!"}
HELPERS = {
    "__aegisEscapeHtml": "function __aegisEscapeHtml(value) {\n  return String(value).replace(/[&<>\"']/g, (ch) => "
                         "({ \"&\": \"&amp;\", \"<\": \"&lt;\", \">\": \"&gt;\", '\"': \"&quot;\", \"'\": \"&#39;\" })[ch]);\n}\n",
    "__aegisNoOperators": "function __aegisNoOperators(value) {\n  return value !== null && typeof value === \"object\" "
                          "? String(value) : value;\n}\n",
}


# ---------------------------------------------------------------- lexer --
@dataclass
class T:
    kind: str           # id, str, tpl, num, p (punctuation), re
    text: str
    start: int
    end: int
    parts: list = field(default_factory=list)   # tpl: [(start, end, tokens)] of each ${...}


class LexError(ValueError):
    pass


def _lex(src: str, i: int = 0, nested: bool = False) -> tuple[list[T], int]:
    out: list[T] = []
    depth, n = 0, len(src)
    while i < n:
        ch = src[i]
        if ch in " \t\r\n\ufeff\u00a0":
            i += 1
        elif src.startswith("//", i) or (i == 0 and src.startswith("#!")):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                raise LexError("unclosed comment")
            i = j + 2
        elif ch in "'\"":
            j = i + 1
            while j < n and src[j] != ch:
                if src[j] == "\\":
                    j += 1
                elif src[j] == "\n":
                    raise LexError("unclosed string")
                j += 1
            if j >= n:
                raise LexError("unclosed string")
            out.append(T("str", src[i:j + 1], i, j + 1))
            i = j + 1
        elif ch == "`":
            j, parts = i + 1, []
            while True:
                if j >= n:
                    raise LexError("unclosed template")
                if src[j] == "\\":
                    j += 2
                elif src[j] == "`":
                    break
                elif src.startswith("${", j):
                    inner, close = _lex(src, j + 2, nested=True)
                    parts.append((j + 2, close, inner))
                    j = close + 1
                else:
                    j += 1
            out.append(T("tpl", src[i:j + 1], i, j + 1, parts))
            i = j + 1
        elif ch.isdigit() or (ch == "." and i + 1 < n and src[i + 1].isdigit()):
            m = re.compile(r"0[xXoObB][\da-fA-F_]+n?|[\d_]*\.?[\d_]+(?:[eE][+-]?\d+)?n?").match(src, i)
            out.append(T("num", m.group(0), i, m.end()))
            i = m.end()
        elif ch.isalpha() or ch in "_$#" or ord(ch) > 127:
            m = re.compile(r"[#\w$\u0080-\uffff]+").match(src, i)
            out.append(T("id", m.group(0), i, m.end()))
            i = m.end()
        elif ch == "/" and _regex_allowed(out):
            j, klass = i + 1, False
            while j < n:
                c = src[j]
                if c == "\\":
                    j += 1
                elif c == "[":
                    klass = True
                elif c == "]":
                    klass = False
                elif c == "/" and not klass:
                    break
                elif c == "\n":
                    raise LexError("unclosed regular expression")
                j += 1
            m = re.compile(r"[a-z]*").match(src, j + 1)
            out.append(T("re", src[i:m.end()], i, m.end()))
            i = m.end()
        else:
            if nested and ch == "}" and depth == 0:
                return out, i
            if ch in "{([":
                depth += ch == "{"
            elif ch == "}":
                depth -= 1
            text = next((p for p in PUNCT if src.startswith(p, i)), ch)
            out.append(T("p", text, i, i + len(text)))
            i += len(text)
    if nested:
        raise LexError("unclosed ${")
    return out, i


def _regex_allowed(out: list[T]) -> bool:
    if not out:
        return True
    prev = out[-1]
    if prev.kind in ("num", "str", "tpl", "re"):
        return False
    if prev.kind == "id":
        return prev.text in REGEX_AFTER
    return prev.text not in (")", "]", "}")


def tokenize(src: str) -> list[T]:
    return _lex(src)[0]


# ------------------------------------------------------------- analysis --
class Analysis:
    def __init__(self, path: str, src: str):
        self.path, self.src = path, src
        self.toks = tokenize(src)
        self.lines = [m.start() for m in re.finditer("\n", src)]
        self._close: dict[int, dict[int, int]] = {}
        self.esm = bool(re.search(r"^\s*(?:import\s[^(]|export\s)", src, re.M))
        self.tainted: set[str] = set()
        for _ in range(4):
            before = len(self.tainted)
            self._collect(self.toks)
            if len(self.tainted) == before:
                break

    # -- structure --
    def close(self, toks: list[T], i: int) -> int:
        table = self._close.get(id(toks))
        if table is None:
            table, stack = {}, []
            for k, t in enumerate(toks):
                if t.kind == "p" and t.text in "([{" and len(t.text) == 1:
                    stack.append(k)
                elif t.kind == "p" and t.text in ")]}" and len(t.text) == 1 and stack:
                    table[stack.pop()] = k
            self._close[id(toks)] = table
        return table.get(i, len(toks) - 1)

    def args(self, toks: list[T], open_: int) -> list[tuple[int, int]]:
        end, out, start, k = self.close(toks, open_), [], open_ + 1, open_ + 1
        while k < end:
            t = toks[k]
            if t.kind == "p" and t.text in "([{":
                k = self.close(toks, k) + 1
                continue
            if t.kind == "p" and t.text == ",":
                out.append((start, k))
                start = k + 1
            k += 1
        if start < end:
            out.append((start, end))
        return out

    def primary_end(self, toks: list[T], i: int) -> int:
        k = i + 1
        while k < len(toks):
            t = toks[k]
            if t.kind == "p" and t.text in (".", "?.") and k + 1 < len(toks) and toks[k + 1].kind == "id":
                k += 2
            elif t.kind == "p" and t.text in ("(", "[") and not self._newline_before(toks, k):
                k = self.close(toks, k) + 1
            else:
                break
        return k

    def expr_end(self, toks: list[T], s: int) -> int:
        k = s
        while k < len(toks):
            t = toks[k]
            if t.kind == "p" and t.text in ("(", "[", "{"):
                k = self.close(toks, k) + 1
                continue
            if t.kind == "p" and t.text in (";", ",", ")", "]", "}"):
                return k
            if k > s and self._newline_before(toks, k) and toks[k - 1].text not in CONTINUES \
                    and t.text not in CONTINUES - {"(", "[", "{", "!"}:
                return k
            k += 1
        return k

    def _newline_before(self, toks: list[T], k: int) -> bool:
        return k > 0 and "\n" in self.src[toks[k - 1].end:toks[k].start]

    def text(self, toks: list[T], i: int, j: int) -> str:
        return self.src[toks[i].start:toks[j - 1].end] if j > i else ""

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self.lines, offset - 1) + 1

    # -- taint --
    def leaves(self, toks: list[T], i: int, j: int, cls: str) -> list[tuple[list[T], int, int]]:
        """Each smallest piece of [i, j) that carries request data, unless a sanitizer for `cls` wraps it."""
        out, k = [], i
        while k < j:
            t = toks[k]
            prop = k > 0 and toks[k - 1].kind == "p" and toks[k - 1].text in (".", "?.")
            if t.kind == "id" and t.text in SANITIZERS[cls] and k + 1 < j and toks[k + 1].text in ("(", "."):
                k = self.close(toks, k + 1) + 1 if toks[k + 1].text == "(" else self.primary_end(toks, k)
                continue
            if t.kind == "id" and not prop:
                e = min(self.primary_end(toks, k), j)
                chain = re.sub(r"\s+", "", self.text(toks, k, e))
                own = t.text in self.tainted and not chain.startswith(t.text + "(") \
                    and not re.match(rf"{re.escape(t.text)}\??\.length\b", chain)
                if SOURCE_RX.search(chain) or own:
                    out.append((toks, k, e))
                    k = e
                    continue
            elif t.kind == "tpl":
                for _, _, inner in t.parts:
                    out += self.leaves(inner, 0, len(inner), cls)
            k += 1
        return out

    def tainted_expr(self, toks: list[T], i: int, j: int, cls: str = "url") -> bool:
        return bool(self.leaves(toks, i, j, cls))

    def _collect(self, toks: list[T]) -> None:
        for k, t in enumerate(toks):
            if t.kind == "tpl":
                for _, _, inner in t.parts:
                    self._collect(inner)
            if t.kind == "id" and t.text in ("const", "let", "var"):
                m = k + 1
                while m < len(toks):
                    names, value = self._binding(toks, m)
                    if value is None:
                        break
                    end = self.expr_end(toks, value)
                    if names and self.tainted_expr(toks, value, end, "url"):
                        self.tainted.update(names)
                    if end < len(toks) and toks[end].text == ",":
                        m = end + 1
                    else:
                        break
            elif t.kind == "id" and k + 1 < len(toks) and toks[k + 1].text in ("=", "+=") and not (
                    k > 0 and toks[k - 1].text in (".", "?.", "const", "let", "var")):
                end = self.expr_end(toks, k + 2)
                if self.tainted_expr(toks, k + 2, end, "url"):
                    self.tainted.add(t.text)

    def _binding(self, toks: list[T], m: int) -> tuple[set[str], int | None]:
        if m >= len(toks):
            return set(), None
        t = toks[m]
        if t.kind == "id" and m + 1 < len(toks) and toks[m + 1].text == "=":
            return {t.text}, m + 2
        if t.kind == "p" and t.text in ("{", "["):
            close = self.close(toks, m)
            if close + 1 < len(toks) and toks[close + 1].text == "=":
                names, k = set(), m + 1
                while k < close:
                    tk = toks[k]
                    if tk.kind == "p" and tk.text in ("{", "["):
                        k += 1
                        continue
                    if tk.kind == "p" and tk.text == "=":       # default value: skip to the next binding
                        k = self.expr_end(toks, k + 1)
                        continue
                    if tk.kind == "id" and toks[k + 1].text in (",", "}", "]", "=") and toks[k - 1].text != ".":
                        names.add(tk.text)
                    k += 1
                return names, close + 2
        return set(), None

    # -- sinks --
    def sinks(self):
        """(rule, callee index, args, toks) for every dangerous call that receives request data."""
        yield from self._sinks(self.toks)

    def _sinks(self, toks: list[T]):
        for k, t in enumerate(toks):
            if t.kind == "tpl":
                for _, _, inner in t.parts:
                    yield from self._sinks(inner)
            if t.kind != "id" or k + 1 >= len(toks) or toks[k + 1].text != "(":
                continue
            name = t.text
            member = k > 0 and toks[k - 1].text in (".", "?.")
            obj = toks[k - 2].text if member and k > 1 else ""
            if k > 0 and toks[k - 1].text == "function":
                continue
            args = self.args(toks, k + 1)
            if not args:
                continue
            a0, b0 = args[0]
            static = self._static_text(toks, a0, b0)
            if name in ("exec", "execSync") and (not member or obj in ("child_process", "cp", "childProcess", "proc")) \
                    and not SQL_RX.search(static) and self.tainted_expr(toks, a0, b0, "cmd"):
                yield "JS-CMDI", k, args, toks
            elif name in ("query", "execute", "raw", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe", "prepare",
                          "all", "get", "run", "each", "exec") and SQL_RX.search(static) \
                    and self.tainted_expr(toks, a0, b0, "sql"):
                yield "JS-SQLI", k, args, toks
            elif name in ("send", "write", "end", "html") and member and obj in ("res", "response", "reply", "c") \
                    and self.tainted_expr(toks, a0, b0, "xss"):
                yield "JS-XSS", k, args, toks
            elif name in ("readFile", "readFileSync", "createReadStream", "sendFile", "download", "unlink",
                          "unlinkSync", "writeFile", "writeFileSync", "appendFile", "appendFileSync", "readdir",
                          "readdirSync", "rm", "rmSync", "createWriteStream", "open", "openSync") \
                    and (not member or obj in ("fs", "fsp", "promises", "res", "response", "fse")) \
                    and self.tainted_expr(toks, a0, b0, "path"):
                yield "JS-PATH", k, args, toks
            elif name in ("find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne",
                          "updateMany", "deleteOne", "deleteMany", "countDocuments", "exists") and member \
                    and self.tainted_expr(toks, a0, b0, "nosql"):
                yield "JS-NOSQL", k, args, toks
            elif (name == "eval" and not member) or (name == "Function" and k > 0 and toks[k - 1].text == "new") \
                    or (name.startswith("runIn") and obj == "vm"):
                if any(self.tainted_expr(toks, a, b, "code") for a, b in args):
                    yield "JS-CODE", k, args, toks
            elif (name == "fetch" and not member) or (obj in ("axios", "got", "http", "https", "superagent", "needle")
                                                      and name in ("get", "post", "put", "request", "delete")) \
                    or (name in ("axios", "got") and not member):
                if self.tainted_expr(toks, a0, b0, "url"):
                    yield "JS-SSRF", k, args, toks
            elif name == "redirect" and member and obj in ("res", "response", "reply", "ctx", "c") \
                    and self.tainted_expr(toks, args[-1][0], args[-1][1], "url"):
                yield "JS-REDIRECT", k, args, toks

    def _static_text(self, toks: list[T], i: int, j: int) -> str:
        parts = []
        for t in toks[i:j]:
            if t.kind == "str":
                parts.append(t.text[1:-1])
            elif t.kind == "tpl":
                text, last = "", t.start + 1
                for s, e, _ in t.parts:
                    text += self.src[last:s - 2] + " ? "
                    last = e + 1
                parts.append(text + self.src[last:t.end - 1])
        return " ".join(parts)

    def findings(self) -> list[tuple[Finding, tuple]]:
        out, seen = [], set()
        for rule, k, args, toks in self.sinks():
            key = (rule, toks[k].start)
            if key in seen:
                continue
            seen.add(key)
            title, cwe, severity = RULES[rule]
            line = self.line(toks[k].start)
            snippet = self.src.splitlines()[line - 1].strip()[:200] if self.src.splitlines() else ""
            call = toks[k].text
            out.append((Finding(rule, title, cwe, severity, self.path, line, 0, line, 0, None, snippet,
                                f"Request data reaches {call}()" + (f": {ADVICE[rule]}" if rule in ADVICE else ""),
                                True, rule not in ("JS-SSRF", "JS-REDIRECT")), (rule, k, args, toks)))
        return out


def scan_js(path: str, source: str | None = None) -> list[Finding]:
    src = source if source is not None else read_source(path)
    try:
        return [f for f, _ in Analysis(path, src).findings()]
    except LexError:
        return []


def read_source(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def write_source(path: str, source: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(source)


def iter_js_files(root, exclude=()) -> list[Path]:
    import fnmatch
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix in EXTENSIONS else []
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if not name.endswith(EXTENSIONS) or name.endswith(".min.js") or path.stat().st_size > 500_000:
                continue
            rel = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) for pat in exclude):
                continue
            out.append(path)
    return out


def scan_js_path(root, exclude=(), errors: list[str] | None = None) -> list[Finding]:
    findings = []
    for path in iter_js_files(root, exclude):
        try:
            findings += [f for f, _ in Analysis(str(path), read_source(str(path))).findings()]
        except (LexError, RecursionError) as exc:
            if errors is not None:
                errors.append(f"{path}: {exc}")
    return findings


# ------------------------------------------------------------------ fixes --
class Unfixable(Exception):
    pass


def _quote(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"


def _pieces(a: Analysis, toks: list[T], i: int, j: int) -> list[tuple[str, str]]:
    """A string argument as ("s", text) and ("e", expression) pieces: a template literal or '...' + x + '...'."""
    if j - i == 1 and toks[i].kind == "tpl":
        t, out, last = toks[i], [], toks[i].start + 1
        for s, e, _ in t.parts:
            out.append(("s", _unescape_tpl(a.src[last:s - 2])))
            out.append(("e", a.src[s:e].strip()))
            last = e + 1
        out.append(("s", _unescape_tpl(a.src[last:t.end - 1])))
        return out
    out, start, k = [], i, i
    while k <= j:
        if k == j or (toks[k].kind == "p" and toks[k].text == "+"):
            if start == k:
                raise Unfixable("not a simple string")
            if k - start == 1 and toks[start].kind == "str":
                if "\\" in toks[start].text:
                    raise Unfixable("escapes in the query text")
                out.append(("s", toks[start].text[1:-1]))
            elif k - start == 1 and toks[start].kind == "tpl" and toks[start].parts:
                out += _pieces(a, toks, start, k)
            elif k - start == 1 and toks[start].kind == "tpl":
                out.append(("s", _unescape_tpl(toks[start].text[1:-1])))
            else:
                out.append(("e", a.text(toks, start, k)))
            start = k + 1
        elif toks[k].kind == "p" and toks[k].text in ("(", "[", "{"):
            k = a.close(toks, k)
        k += 1
    return out


def _unescape_tpl(text: str) -> str:
    if "\\" in text:
        raise Unfixable("escapes in the query text")
    return text


def _fix_sql(a: Analysis, k: int, args, toks: list[T]) -> list[tuple[int, int, str]]:
    name = toks[k].text
    if name == "prepare":
        raise Unfixable("prepared statement: pass the values to .get()/.run() by hand")
    src = a.src
    pg = bool(re.search(r"""(?:require\(\s*|from\s+)['"](?:node:)?(?:pg|postgres|pg-promise)['"]""", src)) \
        or name.endswith("RawUnsafe")
    qmark = bool(re.search(r"""(?:require\(\s*|from\s+)['"](?:mysql2?(?:/promise)?|sqlite3?|better-sqlite3|knex)['"]""", src))
    if not pg and not qmark:
        raise Unfixable("unknown database driver: placeholder style not known")
    if len(args) > 2 or (len(args) == 2 and not _is_function(a, toks, *args[1])):
        raise Unfixable("the call already has more arguments")
    pieces = _pieces(a, toks, *args[0])
    sql, params, quote, n = "", [], None, 0
    for idx, (kind, value) in enumerate(pieces):
        if kind == "s":
            for ch in value:
                if quote and ch == quote:
                    quote = None
                elif not quote and ch in "'\"":
                    quote = ch
            sql += value
            continue
        if quote:                                    # inside a quoted SQL string: the whole string becomes one value
            open_at = sql.rfind(quote)
            nxt = pieces[idx + 1][1] if idx + 1 < len(pieces) else ""
            close_at = nxt.find(quote)
            if close_at < 0:
                raise Unfixable("several values inside one quoted SQL string")
            before, after = sql[open_at + 1:], nxt[:close_at]
            value = value if not before and not after else \
                "`" + before.replace("`", "\\`") + "${" + value + "}" + after.replace("`", "\\`") + "`"
            sql = sql[:open_at]
            pieces[idx + 1] = ("s", nxt[close_at + 1:])
            quote = None
        elif IDENT_BEFORE_RX.search(sql):
            raise Unfixable("request data is a table or column name: needs an allow-list")
        elif re.search(r"(?i)\b(?:limit|offset)\s*$", sql):
            value = f"Number({value})"
        n += 1
        sql += f"${n}" if pg else "?"
        params.append(value)
    if not params:
        raise Unfixable("nothing to parameterize")
    a0, b0 = args[0]
    new_sql = _quote(sql)
    if name.endswith("RawUnsafe"):
        return [(toks[a0].start, toks[b0 - 1].end, new_sql + ", " + ", ".join(params))]
    return [(toks[a0].start, toks[b0 - 1].end, new_sql + ", [" + ", ".join(params) + "]")]


def _is_function(a: Analysis, toks: list[T], i: int, j: int) -> bool:
    return toks[i].text in ("function", "async") or any(t.text == "=>" for t in toks[i:j])


def _fix_cmd(a: Analysis, k: int, args, toks: list[T]) -> list[tuple[int, int, str]]:
    pieces = _pieces(a, toks, *args[0])
    words, cur, cur_dyn = [], [], False
    for kind, value in pieces:
        if kind == "s":
            if SHELL_RX.search(value):
                raise Unfixable("the command uses shell features (pipes, quotes, redirects)")
            for part in re.split(r"(\s+)", value):
                if part.isspace():
                    if cur:
                        words.append((cur, cur_dyn))
                    cur, cur_dyn = [], False
                elif part:
                    cur.append(("s", part))
        else:
            cur.append(("e", value))
            cur_dyn = True
    if cur:
        words.append((cur, cur_dyn))
    if not words or words[0][1]:
        raise Unfixable("the program itself comes from the request")
    program = "".join(v for _, v in words[0][0])

    def render(parts):
        if len(parts) == 1:
            kind, value = parts[0]
            return _quote(value) if kind == "s" else value
        return "`" + "".join(v.replace("`", "\\`") if kd == "s" else "${" + v + "}" for kd, v in parts) + "`"

    new_name = "execFile" if toks[k].text == "exec" else "execFileSync"
    edits = [(toks[k].start, toks[k].end, new_name)]
    a0, b0 = args[0]
    edits.append((toks[a0].start, toks[b0 - 1].end, _quote(program) + ", [" + ", ".join(render(w) for w, _ in words[1:]) + "]"))
    member = k > 0 and toks[k - 1].text in (".", "?.")
    if not member:
        edits += _add_import(a, toks[k].text, new_name)
    return edits


def _add_import(a: Analysis, have: str, want: str) -> list[tuple[int, int, str]]:
    """Add `want` next to `have` where it comes from child_process (destructured require or named import)."""
    rx = re.compile(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*['\"](?:node:)?child_process['\"]\s*\)"
                    r"|import\s*\{([^}]*)\}\s*from\s*['\"](?:node:)?child_process['\"]")
    for m in rx.finditer(a.src):
        group = 1 if m.group(1) is not None else 2
        names = [n.strip().split(":")[0].split(" as ")[0].strip() for n in m.group(group).split(",")]
        if have in names:
            if want in names:
                return []
            at = m.start(group) + len(m.group(group).rstrip())
            return [(at, at, (", " if m.group(group).strip() else "") + want)]
    raise Unfixable(f"{have} does not come from a destructured child_process import")


def _wrap(a: Analysis, toks: list[T], i: int, j: int, cls: str, fn: str) -> list[tuple[int, int, str]]:
    edits = []
    for ltoks, s, e in a.leaves(toks, i, j, cls):
        if s > 0 and ltoks[s - 1].kind == "id" and ltoks[s - 1].text == "await":
            s -= 1                                     # escape the value, not the promise
        edits.append((ltoks[s].start, ltoks[s].start, fn + "("))
        edits.append((ltoks[e - 1].end, ltoks[e - 1].end, ")"))
    return edits


def _helper_edit(a: Analysis, name: str) -> list[tuple[int, int, str]]:
    if re.search(rf"\bfunction\s+{name}\b", a.src):
        return []
    at = 0
    m = re.match(r"(#![^\n]*\n)?(\s*(['\"])use strict\3;?[^\n]*\n)?", a.src)
    if m:
        at = m.end()
    return [(at, at, HELPERS[name])]


def _path_module(a: Analysis) -> tuple[str, list]:
    m = re.search(r"""(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"](?:node:)?path['"]\s*\)"""
                  r"""|import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['"](?:node:)?path['"]""", a.src)
    if m:
        return (m.group(1) or m.group(2)) + ".basename", []
    if re.search(r"\b__aegisBasename\b", a.src):
        return "__aegisBasename", []
    line = ("import { basename as __aegisBasename } from \"node:path\";\n" if a.esm
            else "const { basename: __aegisBasename } = require(\"path\");\n")
    at = 0
    m = re.match(r"(#![^\n]*\n)?(\s*(['\"])use strict\3;?[^\n]*\n)?", a.src)
    if m:
        at = m.end()
    return "__aegisBasename", [(at, at, line)]


def _fix_nosql(a: Analysis, k: int, args, toks: list[T]) -> list[tuple[int, int, str]]:
    a0, b0 = args[0]
    if toks[a0].text != "{" or a.close(toks, a0) != b0 - 1:
        raise Unfixable("the whole query object comes from the request")
    edits, start, m, end = [], a0 + 1, a0 + 1, b0 - 1
    props = []
    while m <= end:
        if m == end or toks[m].text == ",":
            if m > start:
                props.append((start, m))
            start = m + 1
        elif toks[m].text in ("(", "[", "{"):
            m = a.close(toks, m)
        m += 1
    for s, e in props:
        if toks[s].text in ("$where", "'$where'", '"$where"') and a.tainted_expr(toks, s, e, "nosql"):
            raise Unfixable("$where runs JavaScript in the database")
        colon = next((q for q in range(s, e) if toks[q].text == ":"), None)
        if colon is None:
            if e - s == 1 and toks[s].kind == "id" and toks[s].text in a.tainted:
                edits.append((toks[s].start, toks[s].end, f"{toks[s].text}: __aegisNoOperators({toks[s].text})"))
            continue
        v0 = colon + 1
        if toks[v0].text == "{":
            continue                                   # an operator object written in the code
        for ltoks, ls, le in a.leaves(toks, v0, e, "nosql"):
            if ltoks is toks and ls == v0 and le == e:
                edits.append((toks[ls].start, toks[ls].start, "__aegisNoOperators("))
                edits.append((toks[le - 1].end, toks[le - 1].end, ")"))
    if not edits:
        raise Unfixable("request data is not a plain value of the query")
    return edits + _helper_edit(a, "__aegisNoOperators")


def fix_candidate(a: Analysis, rule: str, k: int, args, toks: list[T]) -> tuple[str, str]:
    """(patched source, description) for one finding, or Unfixable."""
    a0, b0 = args[0]
    if rule == "JS-SQLI":
        edits, words = _fix_sql(a, k, args, toks), "values passed as query parameters, not in the SQL text"
    elif rule == "JS-CMDI":
        edits, words = _fix_cmd(a, k, args, toks), "runs the program with an argument list, without a shell"
    elif rule == "JS-XSS":
        edits = _wrap(a, toks, a0, b0, "xss", "__aegisEscapeHtml") + _helper_edit(a, "__aegisEscapeHtml")
        words = "request values escaped for HTML"
    elif rule == "JS-PATH":
        fn, extra = _path_module(a)
        edits, words = _wrap(a, toks, a0, b0, "path", fn) + extra, "only the file name from the request is used"
    elif rule == "JS-NOSQL":
        edits, words = _fix_nosql(a, k, args, toks), "request objects turned to text, so query operators cannot be injected"
    elif rule == "JS-CODE":
        if toks[k].text != "eval" or len(args) != 1:
            raise Unfixable("new Function / vm cannot be replaced automatically")
        edits, words = [(toks[k].start, toks[k].end, "JSON.parse")], "eval replaced with JSON.parse"
    else:
        raise Unfixable(ADVICE.get(rule, "needs a human"))
    if not edits:
        raise Unfixable("nothing to change")
    src = a.src
    for s, e, text in sorted(edits, key=lambda x: (x[0], x[1]), reverse=True):
        src = src[:s] + text + src[e:]
    return src, words


def node_binary() -> str | None:
    return os.environ.get("AEGIS_NODE") or shutil.which("node")


def syntax_ok(source: str, esm: bool) -> bool:
    node = node_binary()
    if not node:
        return False
    with tempfile.NamedTemporaryFile("w", suffix=".mjs" if esm else ".cjs", delete=False, encoding="utf-8") as fh:
        fh.write(source)
    try:
        proc = subprocess.run([node, "--check", fh.name], capture_output=True, text=True, timeout=60)  # aegis: ignore[AEG002]
        return proc.returncode == 0
    finally:
        os.unlink(fh.name)


def fix_js(path: str, select=None, test_cmd: str | None = None, cwd: str | None = None,
           write: bool = True, max_rounds: int = 60):
    from ..patcher.engine import run_tests_on_copy, unified_diff
    from .php import PhpFixReport
    original = read_source(path)
    report = PhpFixReport(path, original, original)
    source, refused = original, set()
    if node_binary() is None:
        for f in scan_js(path, source):
            report.escalated.append(Escalation(f, "install Node.js to verify fixes"))
        return report
    for _ in range(max_rounds):
        try:
            a = Analysis(path, source)
        except LexError:
            break
        items = [(f, ctx) for f, ctx in a.findings() if (not select or f.rule_id in select)
                 and _key(a, ctx) not in refused]
        if not items:
            break
        finding, (rule, k, args, toks) = items[0]
        try:
            candidate, words = fix_candidate(a, rule, k, args, toks)
        except Unfixable as exc:
            refused.add(_key(a, (rule, k, args, toks)))
            report.escalated.append(Escalation(finding, str(exc)))
            continue
        before = _counts(scan_js(path, source))
        after = _counts(scan_js(path, candidate))
        checks = {"syntax": syntax_ok(candidate, a.esm),
                  "fixed": after.get(rule, 0) == before.get(rule, 0) - 1,
                  "no_new": all(after.get(r, 0) <= n for r, n in before.items()) and set(after) <= set(before)}
        if test_cmd and all(checks.values()):
            checks["tests"], _ = run_tests_on_copy(path, candidate, test_cmd, cwd)
        ok = all(checks.values())
        report.patches.append(Patch(finding, words, unified_diff(source, candidate, path), ok, checks))
        if not ok:
            report.patches.pop()
            refused.add(_key(a, (rule, k, args, toks)))
            report.escalated.append(Escalation(finding, "the fix did not pass its checks: "
                                               + ", ".join(k for k, v in checks.items() if not v)))
            continue
        source = candidate
    report.patched = source
    if write and report.changed:
        write_source(path, source)
    return report


def _key(a: Analysis, ctx) -> tuple:
    rule, k, args, toks = ctx
    return rule, toks[k].text, re.sub(r"\s+", "", a.text(toks, *args[0]))


def _counts(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.rule_id] = out.get(f.rule_id, 0) + 1
    return out
