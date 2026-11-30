"""PHP: find request data that reaches a dangerous call, and fix the common cases with a verified patch.

The managed edge protects WordPress, 1C-Bitrix and OpenCart sites; their themes, plugins and components are
PHP. Parsing uses PHP's own tokenizer (`token_get_all`, run through the `php` binary), so strings,
interpolation and comments are read exactly as PHP reads them. Without `php` on PATH, PHP files are skipped
and the caller is told.

Taint is followed inside one file: superglobals ($_GET, $_POST, $_REQUEST, $_COOKIE, $_FILES and the
request parts of $_SERVER) and variables assigned from them, per function, through `=`, `.=`, foreach and
interpolation, until a sanitizer that suits the sink (intval for anything, esc_sql / $DB->ForSql /
mysqli_real_escape_string for SQL, htmlspecialchars / esc_html for HTML, escapeshellarg for commands).

Fixed automatically, each patch checked with `php -l`, a re-scan and the project's tests when given:
  PHP-XSS     echo / print of request data          -> htmlspecialchars((string)(...), ENT_QUOTES, 'UTF-8')
  PHP-CMDI    request data in a shell command        -> escapeshellarg(...) (its own quotes replace the old ones)
  PHP-SQLI    request data in SQL text: inside quotes -> esc_sql ($wpdb), $DB->ForSql (Bitrix),
              mysqli_real_escape_string($link, ...); after =, <, >, IN (, LIMIT, OFFSET -> intval(...)
  PHP-DESER   unserialize(request data)              -> unserialize(..., ['allowed_classes' => false])
Reported with advice, never patched: file inclusion and file access (the fix is an allow-list only the
author can write), eval / assert / create_function, SQL in places the rules cannot place.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Escalation, Finding, Patch

SOURCES = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"}
SERVER_TAINTED = re.compile(r"^['\"](HTTP_\w+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ORIG_PATH_INFO)['\"]$")
CLASSES = ("sql", "xss", "cmd", "path", "code", "deser")
CLEAN_ALL = {"intval", "absint", "floatval", "boolval", "count", "strlen", "md5", "sha1", "crc32", "hash",
             "password_hash", "is_numeric", "ctype_digit", "ctype_alnum", "ctype_alpha", "in_array", "isset", "empty",
             "round", "abs", "min", "max", "uniqid", "number_format", "filter_var", "array_key_exists"}
CLEAN = {
    "xss": {"htmlspecialchars", "htmlentities", "esc_html", "esc_attr", "esc_url", "esc_js", "esc_textarea", "wp_kses",
            "wp_kses_post", "sanitize_text_field", "sanitize_email", "sanitize_key", "strip_tags", "urlencode",
            "rawurlencode", "json_encode"},
    "sql": {"esc_sql", "addslashes", "mysqli_real_escape_string", "mysql_real_escape_string", "pg_escape_string",
            "pg_escape_literal", "sanitize_key", "prepare", "quote", "real_escape_string", "ForSql", "escape"},
    "cmd": {"escapeshellarg", "escapeshellcmd"},
    "path": {"basename", "sanitize_file_name"},
    "code": set(), "deser": set(),
}
CLEAN["xss"] |= {"sanitize_url", "esc_url_raw", "esc_html__", "esc_attr__", "htmlspecialcharsbx", "htmlspecialcharsEx",
                 "JSEscape", "PhpToJSObject", "wp_json_encode", "esc_xml"}
CLEAN["sql"] |= {"ForSqlLike", "esc_like"}
# Request data stays request data through these; through any other function the result is not followed (an
# unknown helper may validate, look up or escape: following it would trade precision for noise).
PASSTHROUGH = {"trim", "ltrim", "rtrim", "strtolower", "strtoupper", "mb_strtolower", "mb_strtoupper", "ucfirst",
               "lcfirst", "ucwords", "urldecode", "rawurldecode", "base64_decode", "stripslashes", "stripcslashes",
               "substr", "mb_substr", "str_replace", "str_ireplace", "preg_replace", "sprintf", "vsprintf", "implode",
               "join", "nl2br", "strrev", "str_pad", "html_entity_decode", "htmlspecialchars_decode", "wordwrap",
               "strval", "iconv", "mb_convert_encoding", "explode", "reset", "current", "end", "array_pop",
               "array_shift", "array_values", "str_repeat", "chunk_split", "addcslashes", "unserialize",
               "json_decode", "array_merge", "array_filter", "trim_quotes"}
# Request data read through a framework: Bitrix's $request->getQuery('x'), ->getPost, ->get on a request object.
SOURCE_METHODS = {"getQuery", "getPost", "getCookie", "getQueryList", "getPostList", "getRequestUri", "getFile"}
CASTS = {"T_INT_CAST", "T_DOUBLE_CAST", "T_BOOL_CAST"}
CLEAN_LOWER = {cls: {f.lower() for f in funcs} for cls, funcs in CLEAN.items()}
# Used only as a condition or compared: the value itself goes nowhere.
COMPARE = {"T_IS_EQUAL", "T_IS_IDENTICAL", "T_IS_NOT_EQUAL", "T_IS_NOT_IDENTICAL", "T_IS_SMALLER_OR_EQUAL",
           "T_IS_GREATER_OR_EQUAL", "T_SPACESHIP", "T_BOOLEAN_AND", "T_BOOLEAN_OR", "T_LOGICAL_AND", "T_LOGICAL_OR"}
# A replacement pattern that deletes everything outside a short list of harmless characters.
_WHITELIST = re.compile(r"""^(['"])(/|#|~)(\[\^(?:[\w\s.\-\\]|\\[dws-])*\][+*]?|\\[DW][+*]?)\2[imsxuU]*\1$""")
SQL_FUNCS = {"mysqli_query": 1, "mysql_query": 0, "pg_query": -1, "mysqli_multi_query": 1, "mysqli_real_query": 1}
SQL_METHODS = {"query", "get_results", "get_row", "get_var", "get_col", "exec", "Query", "multi_query",
               "real_query", "unbuffered_query"}
CMD_FUNCS = {"system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec"}
PATH_FUNCS = {"file_get_contents", "readfile", "fopen", "file", "unlink", "file_put_contents", "copy", "rename",
              "fpassthru", "show_source", "highlight_file", "parse_ini_file"}
CODE_FUNCS = {"assert", "create_function"}
INCLUDES = {"T_INCLUDE", "T_INCLUDE_ONCE", "T_REQUIRE", "T_REQUIRE_ONCE"}
SKIP = {"T_WHITESPACE", "T_COMMENT", "T_DOC_COMMENT", "T_OPEN_TAG", "T_INLINE_HTML"}
SKIP_DIRS = {"vendor", "node_modules", "wp-admin", "wp-includes", ".git"}

RULES = {
    "PHP-SQLI": ("SQL injection", "CWE-89", "high", "sql"),
    "PHP-XSS": ("Cross-site scripting", "CWE-79", "medium", "xss"),
    "PHP-CMDI": ("Command injection", "CWE-78", "critical", "cmd"),
    "PHP-LFI": ("File inclusion", "CWE-98", "critical", "path"),
    "PHP-PATH": ("Path traversal", "CWE-22", "high", "path"),
    "PHP-CODE": ("Code injection", "CWE-94", "critical", "code"),
    "PHP-DESER": ("Unsafe deserialization", "CWE-502", "high", "deser"),
}
ADVICE = {
    "PHP-LFI": "Map the parameter to a fixed list of files (`$pages = ['about' => 'about.php']`), never include a path from the request.",
    "PHP-PATH": "Keep files in one folder and take only a name from an allow-list, or basename() plus a check that the file exists there.",
    "PHP-CODE": "Remove eval/assert of request data; choose among fixed functions with an allow-list.",
    "PHP-SQLI": "Use a prepared statement ($wpdb->prepare, PDO/mysqli prepare with bound parameters).",
}
TOKENIZER = (r'$out = []; foreach (array_slice($argv, 1) as $f) { $c = file_get_contents($f); $t = [];'
             r' foreach (token_get_all($c) as $x) { $t[] = is_array($x) ? [token_name($x[0]), $x[1]] : ["", $x]; }'
             r' $out[] = $t; } echo json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE);')


def php_binary() -> str | None:
    return os.environ.get("AEGIS_PHP") or shutil.which("php")


@dataclass
class Tok:
    kind: str     # PHP token name, or "" for a single character such as ";" or "("
    text: str
    start: int    # offset in the source
    line: int

    def is_(self, text: str) -> bool:
        return self.kind == "" and self.text == text


def tokenize_many(paths: list[str]) -> list[list[Tok] | None]:
    php = php_binary()
    if php is None:
        raise FileNotFoundError("php")
    out: list[list[Tok] | None] = []
    for i in range(0, len(paths), 200):
        batch = paths[i:i + 200]
        try:
            proc = subprocess.run([php, "-d", "memory_limit=512M", "-r", TOKENIZER, *batch],  # aegis: ignore[AEG002]
                                  capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
            raw = json.loads(proc.stdout) if proc.returncode == 0 else [None] * len(batch)
        except (subprocess.TimeoutExpired, ValueError):
            raw = [None] * len(batch)
        for toks in raw:
            if toks is None:
                out.append(None)
                continue
            pos, line, conv = 0, 1, []
            for kind, text in toks:
                conv.append(Tok(kind, text, pos, line))
                pos += len(text)
                line += text.count("\n")
            out.append(conv)
    return out


def read_source(path: str) -> str:
    """The file exactly as PHP sees it: line endings kept (\r\n stays \r\n), so token offsets match."""
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def write_source(path: str, source: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(source)


def tokenize(source: str) -> list[Tok]:
    with tempfile.NamedTemporaryFile("w", suffix=".php", delete=False, encoding="utf-8", newline="") as fh:
        fh.write(source)
        name = fh.name
    try:
        toks = tokenize_many([name])[0]
    finally:
        os.unlink(name)
    if toks is None:
        raise ValueError("PHP could not tokenize this file")
    return toks


def php_lint(source: str) -> tuple[bool, str]:
    with tempfile.NamedTemporaryFile("w", suffix=".php", delete=False, encoding="utf-8", newline="") as fh:
        fh.write(source)
        name = fh.name
    try:
        proc = subprocess.run([php_binary() or "php", "-l", name], capture_output=True, text=True,  # aegis: ignore[AEG002]
                              encoding="utf-8", errors="replace", timeout=60)
        return proc.returncode == 0, (proc.stdout + proc.stderr).replace(name, "patched.php")
    finally:
        os.unlink(name)


# ------------------------------------------------------------------ analysis --
@dataclass
class Sink:
    rule: str
    start: int            # token indexes of the argument that carries the data (inclusive, exclusive)
    end: int
    call: str             # the call, for messages and fixes
    obj: str = ""         # $wpdb, $DB, ... for method sinks
    link: str = ""        # mysqli link argument text
    line: int = 0
    stmt: tuple[int, int] = (0, 0)
    taint: dict = field(default_factory=dict)   # the function's tainted variables at this point


@dataclass
class _Scope:
    name: str | None
    depth: int
    taint: dict[str, set[str]] = field(default_factory=dict)


class Analysis:
    def __init__(self, path: str, source: str, toks: list[Tok] | None = None):
        self.path, self.source = path, source
        self.toks = toks if toks is not None else tokenize(source)
        self.sig = [i for i, t in enumerate(self.toks) if t.kind not in SKIP]
        self.findings: list[tuple[Finding, Sink]] = []
        self._run()

    # -- helpers on significant tokens (indexes into self.sig) --
    def t(self, k: int) -> Tok:
        return self.toks[self.sig[k]]

    def _match(self, k: int) -> int:
        """Index of the bracket closing the one at k."""
        open_, close = self.t(k).text, {"(": ")", "[": "]", "{": "}"}[self.t(k).text]
        depth = 0
        for j in range(k, len(self.sig)):
            tok = self.t(j)
            if tok.kind == "" and tok.text == open_ or tok.kind in ("T_CURLY_OPEN", "T_DOLLAR_OPEN_CURLY_BRACES") \
                    and open_ == "{":
                depth += 1
            elif tok.kind == "" and tok.text == close:
                depth -= 1
                if depth == 0:
                    return j
        return len(self.sig) - 1

    def _ref_classes(self, k: int, scope: _Scope) -> tuple[set[str], int]:
        """Taint classes of the reference starting at k (a variable or superglobal), and where it ends."""
        tok = self.t(k)
        end, source = k + 1, False
        while end < len(self.sig) and (self.t(end).is_("[") or self.t(end).kind == "T_OBJECT_OPERATOR"):
            if self.t(end).kind == "T_OBJECT_OPERATOR" and end + 1 < len(self.sig):
                method = self.t(end + 1).text
                source |= method in SOURCE_METHODS or (method == "get" and "request" in tok.text.lower())
            end = self._match(end) + 1 if self.t(end).is_("[") else end + 2
        if source:
            return set(CLASSES), end   # $request->getQuery('id'), $this->request->get('id')
        if tok.text == "$_FILES" and "tmp_name" in self._text(k, end):
            return set(), end          # the server's own temporary file, not the visitor's name for it
        if tok.text in SOURCES:
            return set(CLASSES), end
        if tok.text == "$_SERVER":
            key = self.t(k + 2).text if k + 2 < len(self.sig) and self.t(k + 1).is_("[") else ""
            return (set(CLASSES) if SERVER_TAINTED.match(key) else set()), end
        classes = set(scope.taint.get(tok.text, set()))
        if k + 3 < len(self.sig) and self.t(k + 1).is_("[") and self.t(k + 2).kind == "T_CONSTANT_ENCAPSED_STRING" \
                and self.t(k + 3).is_("]"):
            classes |= scope.taint.get(f"{tok.text}[{self.t(k + 2).text[1:-1]}]", set())   # $v['VALUE']
        elif end == k + 1:   # the whole array: any tainted element counts
            for name, cls in scope.taint.items():
                if name.startswith(tok.text + "["):
                    classes |= cls
        return classes, end

    def _only_tested(self, k: int, end: int, lo: int, hi: int) -> bool:
        """`$x ? ... : ...`, `$x === 'a'`, `!$x`, `$x && ...`: the value is compared, it does not flow on."""
        nxt = self.t(end) if end < hi else None
        prev = self.t(k - 1) if k > lo else None
        if nxt is not None and (nxt.is_("?") or nxt.is_("<") or nxt.is_(">") or nxt.kind in COMPARE):
            return not (nxt.is_("?") and end + 1 < hi and self.t(end + 1).is_(":"))   # $x ?: default flows
        return prev is not None and (prev.is_("!") or prev.is_("<") or prev.is_(">") or prev.kind in COMPARE)

    def _cleaned_by(self, k: int, lo: int) -> set[str]:
        """Classes removed by calls and casts that enclose position k (searched back to lo)."""
        cleaned, depth = set(), 0
        for j in range(k - 1, lo - 1, -1):
            tok = self.t(j)
            if tok.is_(")") or tok.is_("]"):
                depth += 1
            elif tok.is_("(") or tok.is_("["):
                if depth:
                    depth -= 1
                    continue
                name = self.t(j - 1) if j - 1 >= lo else None
                if name is not None and name.kind in ("T_ISSET", "T_EMPTY"):
                    return set(CLASSES)        # isset() / empty() give a boolean
                if name is not None and name.text.lower() == "preg_replace" and _WHITELIST.match(
                        self._text(j + 1, self._args(j)[0][1]) if self._args(j) else ""):
                    return set(CLASSES)        # preg_replace('/[^a-z0-9_]/i', '', $x): only listed characters left
                if name is not None and name.kind in ("T_STRING", "T_NAME_QUALIFIED", "T_NAME_FULLY_QUALIFIED"):
                    short = name.text.rsplit("\\", 1)[-1]
                    if short.lower() in CLEAN_ALL:
                        return set(CLASSES)
                    known = False
                    for cls, funcs in CLEAN_LOWER.items():
                        if short.lower() in funcs:   # PHP function and method names ignore case
                            cleaned.add(cls)
                            known = True
                    if short == "encode" and j - 3 >= lo and self.t(j - 3).text.rsplit("\\", 1)[-1] == "Json":
                        cleaned.add("xss")
                        known = True
                    if not known and short.lower() not in PASSTHROUGH:
                        return set(CLASSES)   # an unknown function: its result is not followed
            elif depth == 0 and tok.kind in CASTS and j == k - 1:
                return set(CLASSES)
            elif depth == 0 and tok.is_(";"):
                break
        return cleaned

    def expr_classes(self, lo: int, hi: int, scope: _Scope) -> set[str]:
        out: set[str] = set()
        k = lo
        while k < hi:
            tok = self.t(k)
            if tok.kind == "T_VARIABLE":
                classes, end = self._ref_classes(k, scope)
                if classes and not self._only_tested(k, end, lo, hi):
                    out |= classes - self._cleaned_by(k, lo)
                k = max(end, k + 1)
                continue
            if tok.kind == "T_STRING" and k + 1 < hi and self.t(k + 1).is_("(") and k > lo and \
                    self.t(k - 1).kind == "T_OBJECT_OPERATOR" and (tok.text in SOURCE_METHODS or (
                        tok.text == "get" and "request" in self.t(k - 2).text.lower())):
                out |= set(CLASSES) - self._cleaned_by(k - 2, lo)   # $request->getQuery('id')
            elif tok.kind == "T_STRING" and tok.text.lower() == "filter_input" and k + 1 < hi \
                    and self.t(k + 1).is_("("):
                args = self._text(k + 2, self._match(k + 1))
                if not re.search(r"FILTER_VALIDATE_(INT|FLOAT|BOOL)|FILTER_SANITIZE_NUMBER", args):
                    out |= set(CLASSES) - self._cleaned_by(k, lo)
            k += 1
        return out

    # -- the walk --
    def _run(self) -> None:
        scopes = [_Scope(None, 0)]
        depth, k, n = 0, 0, len(self.sig)
        pending_fn: str | None = None
        stmt_start = 0
        while k < n:
            tok = self.t(k)
            if tok.kind == "T_FUNCTION":
                nxt = self.t(k + 1) if k + 1 < n else None
                pending_fn = nxt.text if nxt is not None and nxt.kind == "T_STRING" else "{closure}"
            if tok.is_("{") or tok.kind in ("T_CURLY_OPEN", "T_DOLLAR_OPEN_CURLY_BRACES"):
                if tok.is_("{"):
                    self._statement(stmt_start, k, scopes[-1])
                    stmt_start = k + 1
                depth += 1
                if pending_fn is not None and tok.is_("{"):
                    scopes.append(_Scope(pending_fn, depth))
                    pending_fn = None
            elif tok.is_("}"):
                self._statement(stmt_start, k, scopes[-1])
                stmt_start = k + 1
                if len(scopes) > 1 and scopes[-1].depth == depth:
                    scopes.pop()
                depth -= 1
            elif (tok.is_(";") or tok.kind == "T_CLOSE_TAG") and pending_fn is None:
                self._statement(stmt_start, k, scopes[-1])
                stmt_start = k + 1
            elif tok.is_(";"):
                pending_fn = None   # an abstract or interface method: no body
                stmt_start = k + 1
            elif tok.is_("("):
                # parentheses never end a statement: skip to the closing one, but look inside for closures
                close = self._match(k)
                if not any(self.t(j).kind == "T_FUNCTION" for j in range(k, close)):
                    k = close
            k += 1

    def _statement(self, lo: int, hi: int, scope: _Scope) -> None:
        if hi <= lo:
            return
        first = self.t(lo)
        # foreach ($_GET as $k => $v)
        if first.kind == "T_FOREACH":
            close = self._match(lo + 1)
            as_k = next((j for j in range(lo + 2, close) if self.t(j).kind == "T_AS"), None)
            if as_k is not None:
                classes = self.expr_classes(lo + 2, as_k, scope)
                for j in range(as_k + 1, close):
                    if self.t(j).kind == "T_VARIABLE":
                        if classes:
                            scope.taint[self.t(j).text] = set(classes)
                        else:
                            scope.taint.pop(self.t(j).text, None)
            return
        self._sinks(lo, hi, scope)
        # while ($row = ...), if ($x = ...): an assignment in a condition
        if first.kind in ("T_WHILE", "T_IF", "T_ELSEIF") and lo + 2 < hi and self.t(lo + 1).is_("(") \
                and self.t(lo + 2).kind == "T_VARIABLE" and lo + 3 < hi and self.t(lo + 3).is_("="):
            close = self._match(lo + 1)
            classes = self.expr_classes(lo + 4, close, scope)
            if classes:
                scope.taint[self.t(lo + 2).text] = classes
            else:
                scope.taint.pop(self.t(lo + 2).text, None)
            return
        # list($a, $b) = ..., [$a, $b] = ...
        if first.kind == "T_LIST" or first.is_("["):
            close = self._match(lo + 1 if first.kind == "T_LIST" else lo)
            if close + 1 < hi and self.t(close + 1).is_("="):
                classes = self.expr_classes(close + 2, hi, scope)
                for j in range(lo, close):
                    if self.t(j).kind == "T_VARIABLE":
                        if classes:
                            scope.taint[self.t(j).text] = set(classes)
                        else:
                            scope.taint.pop(self.t(j).text, None)
                return
        # $x = ..., $x .= ..., $x['k'] = ...
        if first.kind == "T_VARIABLE":
            j = lo + 1
            while j < hi and self.t(j).is_("["):
                j = self._match(j) + 1
            if j < hi:
                op = self.t(j)
                if op.is_("=") or op.kind in ("T_CONCAT_EQUAL", "T_COALESCE_EQUAL"):
                    classes = self.expr_classes(j + 1, hi, scope)
                    name = first.text
                    key = self.t(lo + 2) if j == lo + 4 else None   # $v['VALUE'] = ...: that element only
                    if key is not None and key.kind == "T_CONSTANT_ENCAPSED_STRING":
                        name, j = f"{first.text}[{key.text[1:-1]}]", lo + 1
                    if op.is_("=") and j == lo + 1:
                        if classes:
                            scope.taint[name] = classes
                        else:
                            scope.taint.pop(name, None)
                    elif classes:
                        scope.taint[name] = scope.taint.get(name, set()) | classes

    def _args(self, open_k: int) -> list[tuple[int, int]]:
        close, out, start, depth = self._match(open_k), [], open_k + 1, 0
        for j in range(open_k + 1, close):
            tok = self.t(j)
            if tok.is_("(") or tok.is_("[") or tok.is_("{"):
                depth += 1
            elif tok.is_(")") or tok.is_("]") or tok.is_("}"):
                depth -= 1
            elif tok.is_(",") and depth == 0:
                out.append((start, j))
                start = j + 1
        if start < close:
            out.append((start, close))
        return out

    def _sinks(self, lo: int, hi: int, scope: _Scope) -> None:
        first = self.t(lo)
        found: list[Sink] = []
        if first.kind in ("T_ECHO", "T_PRINT", "T_OPEN_TAG_WITH_ECHO"):
            found.append(Sink("PHP-XSS", lo + 1, hi, "echo" if first.kind != "T_PRINT" else "print"))
        if first.kind in INCLUDES:
            found.append(Sink("PHP-LFI", lo + 1, hi, first.text.lower()))
        for k in range(lo, hi):
            tok = self.t(k)
            if tok.kind == "T_EVAL" and k + 1 < hi and self.t(k + 1).is_("("):
                arg = self._args(k + 1)
                if arg:
                    found.append(Sink("PHP-CODE", *arg[0], "eval"))
            if tok.is_("`"):
                end = next((j for j in range(k + 1, hi) if self.t(j).is_("`")), hi)
                found.append(Sink("PHP-CMDI", k, end + 1, "backticks"))
            if tok.kind != "T_STRING" or k + 1 >= hi or not self.t(k + 1).is_("("):
                continue
            before = self.t(k - 1) if k > lo else None
            method = before is not None and before.kind in ("T_OBJECT_OPERATOR", "T_NULLSAFE_OBJECT_OPERATOR",
                                                           "T_DOUBLE_COLON")
            if before is not None and before.kind in ("T_FUNCTION", "T_NEW"):
                continue
            args = self._args(k + 1)
            name = tok.text
            if method and name in SQL_METHODS and args:
                obj = self.t(k - 2).text if k - 2 >= lo else ""
                found.append(Sink("PHP-SQLI", *args[0], name, obj=obj))
            elif not method and name.lower() in SQL_FUNCS and args:
                idx = SQL_FUNCS[name.lower()]
                idx = len(args) - 1 if idx < 0 else idx
                if idx < len(args):
                    link = self._text(*args[0]) if idx == 1 and len(args) > 1 else ""
                    found.append(Sink("PHP-SQLI", *args[idx], name, link=link))
            elif not method and name.lower() in CMD_FUNCS and args:
                found.append(Sink("PHP-CMDI", *args[0], name))
            elif not method and name.lower() in PATH_FUNCS and args:
                found.append(Sink("PHP-PATH", *args[0], name))
            elif not method and name.lower() in CODE_FUNCS and args:
                found.append(Sink("PHP-CODE", *args[0], name))
            elif not method and name.lower() == "unserialize" and args:
                if len(args) > 1 and "allowed_classes" in self._text(*args[1]) and "true" not in self._text(*args[1]):
                    continue   # objects refused: nothing to inject
                found.append(Sink("PHP-DESER", *args[0], name, link=str(len(args))))
            elif not method and name.lower() in ("printf", "vprintf") and args:
                found.append(Sink("PHP-XSS", args[0][0], args[-1][1], name))
        for sink in found:
            cls = RULES[sink.rule][3]
            if cls in self.expr_classes(sink.start, sink.end, scope):
                sink.line = self.t(sink.start if sink.start < len(self.sig) else lo).line
                sink.stmt = (lo, hi)
                sink.taint = {name: set(classes) for name, classes in scope.taint.items()}
                self._report(sink, scope)

    def _text(self, lo: int, hi: int) -> str:
        if hi <= lo:
            return ""
        a, b = self.t(lo), self.t(hi - 1)
        return self.source[a.start:b.start + len(b.text)]

    def _report(self, sink: Sink, scope: _Scope) -> None:
        title, cwe, severity, _ = RULES[sink.rule]
        lo, hi = sink.stmt
        snippet = re.sub(r"\s+", " ", self._text(lo, hi))[:160]
        fixable = sink.rule in ("PHP-XSS", "PHP-CMDI", "PHP-SQLI", "PHP-DESER")
        finding = Finding(sink.rule, title, cwe, severity, self.path, sink.line, 0, sink.line, 0, scope.name,
                          snippet, f"Request data reaches {sink.call}()." + (
                              f" {ADVICE[sink.rule]}" if sink.rule in ADVICE else ""), True, fixable)
        self.findings.append((finding, sink))


def scan_php(path: str, source: str | None = None, toks: list[Tok] | None = None) -> list[Finding]:
    if toks is not None:
        source = "".join(t.text for t in toks)   # the offsets are into exactly this text
    elif source is None:
        source = read_source(path)
    return [f for f, _ in Analysis(path, source, toks).findings]


def iter_php_files(root, exclude=()) -> list[Path]:
    import fnmatch
    root = Path(root)
    if root.is_file():
        return [root] if root.suffix == ".php" else []
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")
                             and not f"{rel_dir}/{d}".lstrip("./").startswith("bitrix/modules"))
        for name in sorted(filenames):
            if name.endswith(".php"):
                path = Path(dirpath) / name
                rel = path.relative_to(root).as_posix()
                if not any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p) for p in exclude):
                    out.append(path)
    return out


def scan_php_path(root, exclude=(), errors: list[str] | None = None) -> list[Finding]:
    files = iter_php_files(root, exclude)
    if not files:
        return []
    try:
        all_toks = tokenize_many([str(f) for f in files])
    except FileNotFoundError:
        if errors is not None:
            errors.append(f"{len(files)} PHP file(s) skipped: install php (or set AEGIS_PHP) to scan them")
        return []
    findings = []
    for file, toks in zip(files, all_toks):
        if toks is None:
            if errors is not None:
                errors.append(f"{file}: PHP could not tokenize it")
            continue
        findings.extend(scan_php(str(file), "".join(t.text for t in toks), toks))
    return findings


# --------------------------------------------------------------------- fixes --
WRAP = {"xss": "htmlspecialchars((string)({}), ENT_QUOTES, 'UTF-8')", "cmd": "escapeshellarg({})"}
NUMERIC_BEFORE = re.compile(r"(=|<|>|\bin\s*\(\s*|,\s*|\blimit\s+|\boffset\s+|\bid\s*=\s*)\s*$", re.I)


def _pieces(a: Analysis, lo: int, hi: int) -> list[tuple[str, object]] | None:
    """The expression as concatenated pieces: ("lit", (quote, inner)), ("var", (lo, hi)), ("code", text).
    Interpolated strings are opened up into pieces. None for forms the rewriter does not handle (heredoc)."""
    out: list[tuple[str, object]] = []
    k, start = lo, lo
    depth = 0

    def flush(s, e):
        if e <= s:
            return
        tok = a.t(s)
        if e - s == 1 and tok.kind == "T_CONSTANT_ENCAPSED_STRING":
            out.append(("lit", (tok.text[0], tok.text[1:-1])))
        elif tok.is_('"') and a.t(e - 1).is_('"'):
            j = s + 1
            while j < e - 1:
                inner = a.t(j)
                if inner.kind == "T_ENCAPSED_AND_WHITESPACE":
                    out.append(("lit", ('"', inner.text)))
                    j += 1
                elif inner.kind == "T_VARIABLE":
                    end = j + 1
                    if end < e - 1 and a.t(end).is_("["):
                        end = a._match(end) + 1
                    out.append(("var", (j, end)))
                    j = end
                elif inner.kind == "T_CURLY_OPEN":
                    close = a._match(j)
                    out.append(("var", (j + 1, close)))
                    j = close + 1
                else:
                    raise ValueError("interpolation the rewriter does not handle")
        elif tok.kind == "T_START_HEREDOC":
            raise ValueError("heredoc")
        else:
            out.append(("var", (s, e)))

    try:
        while k < hi:
            tok = a.t(k)
            if tok.is_("(") or tok.is_("[") or tok.is_("{"):
                depth += 1
            elif tok.is_(")") or tok.is_("]") or tok.is_("}"):
                depth -= 1
            elif tok.is_('"') and depth == 0:
                close = next(j for j in range(k + 1, hi) if a.t(j).is_('"'))
                k = close
            elif tok.is_(".") and depth == 0:
                flush(start, k)
                start = k + 1
            k += 1
        flush(start, hi)
    except (ValueError, StopIteration):
        return None
    return out


def _render(pieces) -> str:
    parts = []
    for kind, value in pieces:
        if kind == "lit":
            quote, inner = value
            if inner:
                parts.append(f"{quote}{inner}{quote}")
        else:
            parts.append(value)
    return " . ".join(parts) or "''"


def plan_fix(a: Analysis, finding: Finding, sink: Sink) -> tuple[str, str] | None:
    """(patched source, description) or None."""
    src = a.source
    if sink.rule == "PHP-DESER":
        if sink.link != "1":
            return None
        end_tok = a.t(sink.end - 1)
        at = end_tok.start + len(end_tok.text)
        return src[:at] + ", ['allowed_classes' => false]" + src[at:], "unserialize() may no longer create objects"
    if sink.rule == "PHP-SQLI" and sink.call in ("query", "get_results", "get_row", "get_var", "get_col") \
            and sink.obj == "$wpdb":
        escape = "esc_sql({})"
    elif sink.rule == "PHP-SQLI" and sink.call == "Query" and sink.obj == "$DB":
        escape = "$DB->ForSql({})"
    elif sink.rule == "PHP-SQLI" and sink.call.lower() in ("mysqli_query", "mysqli_real_query", "mysqli_multi_query") \
            and sink.link:
        escape = f"mysqli_real_escape_string({sink.link}, {{}})"
    elif sink.rule == "PHP-SQLI":
        return None
    else:
        escape = WRAP.get(RULES[sink.rule][3])
        if escape is None:
            return None
    cls = RULES[sink.rule][3]
    groups = [(sink.start, sink.end)]
    if sink.rule == "PHP-XSS" and sink.call in ("echo",):
        groups, start, depth = [], sink.start, 0
        for j in range(sink.start, sink.end):
            tok = a.t(j)
            if tok.is_("(") or tok.is_("["):
                depth += 1
            elif tok.is_(")") or tok.is_("]"):
                depth -= 1
            elif tok.is_(",") and depth == 0:
                groups.append((start, j))
                start = j + 1
        groups.append((start, sink.end))
    if sink.rule == "PHP-CMDI" and sink.call == "backticks" or sink.rule == "PHP-XSS" and sink.call not in ("echo", "print"):
        return None
    scope = _Scope(finding.function, 0, sink.taint)
    edits = []
    for lo, hi in groups:
        pieces = _pieces(a, lo, hi)
        if pieces is None:
            return None
        changed = False
        for i, (kind, value) in enumerate(pieces):
            if kind != "var":
                continue
            plo, phi = value
            if cls not in a.expr_classes(plo, phi, scope):
                pieces[i] = ("code", a._text(plo, phi))
                continue
            text = a._text(plo, phi)
            before = pieces[i - 1] if i and pieces[i - 1][0] == "lit" else None
            after = pieces[i + 1] if i + 1 < len(pieces) and pieces[i + 1][0] == "lit" else None
            quoted = before and after and before[1][1][-1:] in ("'", '"') and after[1][1][:1] == before[1][1][-1:]
            if sink.rule == "PHP-SQLI":
                if quoted:
                    pieces[i] = ("code", escape.format(text))  # noqa: E501
                elif before and NUMERIC_BEFORE.search(before[1][1]):
                    pieces[i] = ("code", f"intval({text})")
                else:
                    return None
            elif sink.rule == "PHP-CMDI":
                if quoted:   # escapeshellarg brings its own quotes
                    pieces[i - 1] = ("lit", (before[1][0], before[1][1][:-1]))
                    pieces[i + 1] = ("lit", (after[1][0], after[1][1][1:]))
                pieces[i] = ("code", escape.format(text))
            else:
                pieces[i] = ("code", escape.format(text))
            changed = True
        if changed:
            first, last = a.t(lo), a.t(hi - 1)
            edits.append((first.start, last.start + len(last.text), _render(pieces)))
    if not edits:
        return None
    for s, e, text in sorted(edits, reverse=True):
        src = src[:s] + text + src[e:]
    words = {"PHP-XSS": "escaped for HTML with htmlspecialchars()", "PHP-CMDI": "passed as one argument with escapeshellarg()",
             "PHP-SQLI": "escaped for SQL inside quotes, numbers forced with intval()"}
    return src, f"request data {words[sink.rule]}"


@dataclass
class PhpFixReport:
    path: str
    original: str
    patched: str
    patches: list[Patch] = field(default_factory=list)
    escalated: list[Escalation] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.original != self.patched

    @property
    def diff(self) -> str:
        from ..patcher.engine import unified_diff
        return unified_diff(self.original, self.patched, self.path)


def fix_php(path: str, select=None, test_cmd: str | None = None, cwd: str | None = None,
            write: bool = True, max_rounds: int = 60) -> PhpFixReport:
    """Fix every selected finding in a PHP file, one verified patch at a time (php -l, re-scan, tests)."""
    from ..patcher.engine import run_tests_on_copy, unified_diff
    original = read_source(path)
    source, report, attempted = original, PhpFixReport(path, original, original), set()
    for _ in range(max_rounds):
        analysis = Analysis(path, source)
        todo = [(f, s) for f, s in analysis.findings
                if (select is None or select(f)) and (f.rule_id, f.function, f.snippet) not in attempted]
        if not todo:
            break
        finding, sink = todo[0]
        attempted.add((finding.rule_id, finding.function, finding.snippet))
        if not finding.fixable:
            report.escalated.append(Escalation(finding, ADVICE.get(finding.rule_id, "Needs a human.")))
            continue
        planned = plan_fix(analysis, finding, sink)
        if planned is None:
            report.escalated.append(Escalation(finding, "No built-in rule can fix this form safely. " +
                                               ADVICE.get(finding.rule_id, "")))
            continue
        candidate, description = planned
        checks: dict[str, bool] = {}
        ok, lint = php_lint(candidate)
        checks["syntax"] = ok
        if ok:
            before = [(f.rule_id, f.function) for f, _ in analysis.findings]
            after = [(f.rule_id, f.function) for f in scan_php(path, candidate)]
            key = (finding.rule_id, finding.function)
            checks["fixed"] = after.count(key) < before.count(key)
            checks["no_new"] = all(after.count(k) <= before.count(k) for k in set(after))
            if test_cmd and checks["fixed"] and checks["no_new"]:
                checks["tests"], _ = run_tests_on_copy(path, candidate, test_cmd, cwd)
        if all(checks.values()) and checks.get("fixed"):
            report.patches.append(Patch(finding, description, unified_diff(source, candidate, path), True, checks,
                                        engine="rules"))
            source = candidate
        else:
            failed = ", ".join(k for k, v in checks.items() if not v) or "verification"
            report.escalated.append(Escalation(finding, f"Rule-based patch failed {failed}. "
                                               + (lint.strip()[:200] if not ok else "")))
    report.patched = source
    if write and report.changed:
        write_source(path, source)
    return report
