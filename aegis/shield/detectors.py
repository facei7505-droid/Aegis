"""Attack detectors for request inputs.

Each signal has a weight (0..1). Signals of the same attack class are
combined as independent evidence:  score = 1 - prod(1 - w_i).
A value is reported as an attack when its best class reaches the threshold.

Inputs are normalised first (repeated URL-decoding, HTML entities, SQL comment
padding, null bytes) so that common evasions do not hide the payload.
"""
from __future__ import annotations

import functools
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote, unquote_plus

from . import crs, libinjection

_F = re.IGNORECASE | re.DOTALL

# Shell commands that are not English words: dangerous after any separator.
_STRONG_CMDS = (
    r"whoami|uname|wget|curl|nc|ncat|netcat|socat|telnet|bash|sh|zsh|ksh|dash|busybox|powershell|pwsh|"
    r"cmd(\.exe)?|python[\d.]*|perl|php|ruby|node|ifconfig|ipconfig|systeminfo|tasklist|nslookup|chmod|chown|"
    r"base64|xxd|printf|printenv|ssh|scp|rm|mkfifo|crontab|certutil|bitsadmin|netsh|netstat|wmic|reg|sc|"
    r"schtasks|cscript|wscript|mshta|rundll32|regsvr32"
)
# Commands that are also everyday words ("cat", "type", "net"): lowercase only, and they need
# shell context (end of value, flags, a file argument) to count fully.
_WORD_CMDS = (
    r"cat|ls|id|echo|ping|sleep|touch|type|dir|net|head|tail|more|less|env|find|grep|awk|sed|sort|kill|"
    r"dd|tee|cut|nl|od|wc|which|whereis|hostname|pwd|ps|set|ver"
)
_SEP = r"(?:;|&&?|\|\|?|`|\$\(|\n)"
# Functions an XSS payload calls to prove it ran or to load more code.
_JS_SINKS = r"alert|prompt|confirm|eval|fetch|import|setTimeout|setInterval|Function|atob"
_C = re.DOTALL  # case-sensitive
# Bounded horizontal whitespace. Unbounded \s* after a separator that can itself be a newline makes
# a value of 5,000 newlines quadratic (found in review: one request could stall a worker for seconds).
_HS = r"[ \t]{0,20}"

SIGNATURES: dict[str, list[tuple[str, re.Pattern, float]]] = {
    "sqli": [
        ("tautology", re.compile(r"['\"`)]\s*(or|and|\|\||&&)\s*['\"`(]?\s*[\w'\"]+\s*['\"`)]?\s*(=|like|<>|!=|<|>)\s*['\"`(]?\s*[\w'\"]+", _F), 0.9),
        ("in-list tautology", re.compile(r"(['\"`)]|\A)[ \t]{0,20}(or|and)[ \t]{1,20}['\"]?\w{1,64}['\"]?[ \t]{1,20}in[ \t]{0,20}\("
                                        r"[ \t]{0,20}['\"]?\w", _F), 0.9),
        ("open-quote tautology", re.compile(r"\A[ \t]{0,20}(['\"][ \t]{0,20})?(or|and)[ \t]{1,20}n?(['\"])(\w{0,64})\3[ \t]{0,20}(=|like)"
                                           r"[ \t]{0,20}n?\3\4(\3|[ \t]{0,20}\Z)", _F), 0.85),
        ("dangling quote", re.compile(r"\w['\"][ \t]{0,20}(or|and)[ \t]{1,20}['\"][ \t]{0,20}\Z", _F), 0.85),
        ("anchored comparison", re.compile(r"\A[ \t]{0,20}(['\")][ \t]{0,20})?(or|and)[ \t]{1,20}\d{1,12}[ \t]{0,20}(<=|>=|<>|!=|<|>|=)"
                                          r"[ \t]{0,20}\d{1,12}[ \t]{0,20}(\Z|--|#|/\*|;)", _F), 0.85),
        ("division by zero", re.compile(r"\b(isnull|ifnull|coalesce|nvl)[ \t]{0,10}\([ \t]{0,10}1[ \t]{0,10}/[ \t]{0,10}0[ \t]{0,10}\)", _F), 0.85),
        ("function chain", re.compile(r"\b(?:elt|bin|ord|hex|char|chr|ascii|substr(?:ing)?|mid|concat(?:_ws)?|unhex|conv|cast|"
                                      r"convert|length)[ \t]{0,5}\((?:[^a-z(]{0,40}\b(?:elt|bin|ord|hex|char|chr|ascii|"
                                      r"substr(?:ing)?|mid|concat(?:_ws)?|unhex|conv|cast|convert|length)[ \t]{0,5}\(){2}", _F), 0.85),
        ("exec variable", re.compile(r"\bexec(ute)?[ \t]{0,10}\([ \t]{0,10}@\w|\bselect[ \t]{1,10}@\w{1,64}[ \t]{1,10}(as|into|from)\b", _F), 0.9),
        ("boolean injection", re.compile(
            r"['\"`)]\s*(or|and|\|\|)\s+((not\s+)?(true|false|null)\b|\d+\s*($|--|#|/\*|\)|;))", _F), 0.9),
        ("numeric tautology", re.compile(r"\b(or|and)\s+(\d+)\s*=\s*\2\b", _F), 0.85),
        ("numeric comparison", re.compile(r"^\s*-?\d+\)*\s+(or|and)\s+\d+\s*(<=|>=|<>|!=|<|>|=)\s*\d+\s*($|--|#|/\*|;|\))", _F), 0.85),
        # The comment ends the value (or only junk follows): `admin'--`, `1' -- -`, `x'#`. A quote, a dash and
        # more words is how people write: `"Хит" -- скидка`, `"Pro" #1`.
        ("comment terminator", re.compile(r"['\"`][ \t]{0,20}\){0,8}[ \t]{0,20}(?:--[ \t+\-]{0,20}\Z|#[ \t]{0,20}\Z|"
                                          r"/\*)", _F), 0.85),
        ("closing paren comment", re.compile(r"\)\s*(--|/\*)", _F), 0.6),
        # Column counting and true/false probes: the comment that cuts the rest of the query is the tell.
        # `ORDER BY 3--`, `WHERE 1=1 AND 1=0--`, `HAVING 1=0#`; "sort by 3" or "1=1 is true" has no comment.
        ("clause probe", re.compile(r"\b(order|group)[ \t]{1,20}by[ \t]{1,20}\d{1,6}[ \t]{0,20}(--|#|/\*|;)|"
                                    r"\b(where|having|and|or)[ \t]{1,20}\(?[\w'\"]{1,30}[ \t]{0,20}(=|<>|!=|<|>)[ \t]{0,20}"
                                    r"[\w'\"]{1,30}\)?[ \t]{0,20}(--|#)[ \t+\-]{0,20}\Z", _F), 0.85),
        ("union select", re.compile(r"\bunion\b(\s+(all|distinct))?\s+select\b", _F), 0.95),
        ("subquery", re.compile(r"\(\s*select\b[^)]*\bfrom\b", _F), 0.6),
        ("subquery comparison", re.compile(r"\(\s*select\b.{0,200}?\bfrom\b.{0,200}?\)\s*(=|<|>|!=|<>|\bis\b|\blike\b)", _F), 0.85),
        ("blind function", re.compile(
            r"['\"`)]\s*(or|and)\s+\(*\s*(substr|substring|ascii|ord|char|mid|length|hex|unhex|load_file|"
            r"extractvalue|updatexml|if|case|exists)\s*\(", _F), 0.9),
        ("stacked query", re.compile(
            r";\s*(drop\s+(table|database|view|index)|delete\s+from|insert\s+into|update\s+\w+\s+set|"
            r"alter\s+table|create\s+(table|database|user)|truncate\s+table|exec(ute)?\s*(\(|xp_|sp_)|shutdown\b)", _F), 0.9),
        ("time delay", re.compile(r"\b(sleep|pg_sleep|benchmark|randomblob)\s*\(|\bwaitfor\s+delay\b", _F), 0.8),
        ("quoted statement", re.compile(
            r"['\"`]\s*\)*\s*;?\s*(delete\s+from|drop\s+(table|database)|insert\s+into|update\s+\w+\s+set|"
            r"select\s+[\w*@,\s()]+\s+from|exec(ute)?\s|waitfor\s+delay|shutdown\b)", _F), 0.9),
        ("self tautology", re.compile(r"\b(or|and)\s+(['\"]?)(\w+)\2\s*(=|like)\s*\2\3\2(?!\w)", _F), 0.85),
        ("null test", re.compile(r"['\"`)]\s*(or|and)\s+[\w.]+\s+is\s+(not\s+)?null\b", _F), 0.9),
        ("dangerous procedure", re.compile(r"\b(xp_cmdshell|sp_executesql|sp_oacreate|load_file\s*\(|into\s+(out|dump)file\b|"
                                           r"utl_http|dbms_pipe|exec(ute)?\s+immediate)", _F), 0.95),
        ("sql variable", re.compile(r"\bdeclare\s+@\w+|@@(version|servername|datadir|hostname|basedir|variable)\b", _F), 0.85),
        ("char encoding", re.compile(r"\b(char|chr|nchar)\s*\(\s*\d+(\s*,\s*\d+){2,}\s*\)|\b0x[0-9a-f]{16,}\b", _F), 0.6),
        ("like probe", re.compile(r"\b(or|and)\s+\w+\s+like\s+", _F), 0.6),
        ("schema probe", re.compile(r"\b(information_schema|sqlite_master|pg_catalog|sysobjects|syscolumns|sysusers|"
                                    r"syscomments|msysobjects|all_tab_columns|user_tables|mysql\.user)\b", _F), 0.8),
        ("having tautology", re.compile(r"\bhaving[ \t]{1,20}(\d{1,9})[ \t]{0,20}=[ \t]{0,20}\1\b", _F), 0.85),
        ("anchored string comparison", re.compile(r"\A[ \t]{0,20}(or|and)[ \t]{1,20}'[^'\n]{0,64}'[ \t]{0,20}"
                                                  r"(=|<>|!=|<|>|like)[ \t]{0,20}'", _F), 0.85),
        ("anchored comment", re.compile(r"\A[ \t]{0,20}(or|and)[ \t]{1,20}\d{1,12}[ \t]{0,20}(--|#)", _F), 0.85),
        ("between tautology", re.compile(r"\b(or|and)[ \t]{1,20}(\d{1,9})[ \t]{1,20}between[ \t]{1,20}\d{1,9}"
                                         r"[ \t]{1,20}and[ \t]{1,20}\d{1,9}\b", _F), 0.85),
    ],
    "xss": [
        ("script tag", re.compile(r"<\s*script\b", _F), 0.95),
        # The handler must start an attribute: after a space, a quote or "/" (not "?online=1" inside a link)
        ("event handler", re.compile(r"<[^<>]{0,300}?[\s\"'/`\x00-\x1f]on[a-z]{3,}[ \t]{0,10}=", _F), 0.9),
        ("attribute breakout", re.compile(
            r"[\"'`][^<>\"'`]{0,200}?\bon(focus|blur|error|load|click|dblclick|mouse\w+|pointer\w+|key\w+|input|change|"
            r"submit|toggle|animation\w+|transition\w+|begin|end|drag\w*|wheel|scroll|copy|paste|auxclick|"
            r"contextmenu|show|beforeprint)[ \t]{0,10}=", _F), 0.9),
        ("javascript url", re.compile(r"j[\s\x00-\x1f]*a[\s\x00-\x1f]*v[\s\x00-\x1f]*a[\s\x00-\x1f]*s[\s\x00-\x1f]*"
                                      r"c[\s\x00-\x1f]*r[\s\x00-\x1f]*i[\s\x00-\x1f]*p[\s\x00-\x1f]*t[\s\x00-\x1f]*:", _F), 0.85),
        ("active tag", re.compile(r"<\s*(iframe|svg|object|embed|math|base|meta|link)\b", _F), 0.7),
        ("remote content tag", re.compile(r"<\s*(iframe|frame|embed|object|base|applet)\b[^>]*\b(src|data|code|href)\s*=|xlink:href\s*=", _F), 0.9),
        ("handler in tag", re.compile(r"<[a-z][\w:-]*(\s[^<]*?)?[\s/\"']on[a-z]{3,}\s*=", _F), 0.85),
        ("script breakout", re.compile(r"['\"`]\s*[-+*/;|&]\s*(alert|prompt|confirm|eval|fetch|import)\s*[(`]", _F), 0.9),
        ("vbscript or data url", re.compile(r"\b(vbscript|livescript)\s*:|\bdata\s*:\s*text/html|"
                                            r"=[ \t]{0,10}[\"']?[ \t]{0,10}mocha[ \t]{0,10}:", _F), 0.85),
        ("dom sink", re.compile(r"\b(document\.(cookie|domain|write)|window\.location)\b|\b(alert|prompt|confirm)\s*\(", _F), 0.55),
        # Script context (the value lands inside a <script> block or a JS string): no tag needed.
        ("closing script tag", re.compile(r"<[ \t]{0,10}/[ \t]{0,10}script[ \t]{0,10}>", _F), 0.7),
        ("quote breakout to sink", re.compile(
            r"['\"`\u2018\u2019\u201c\u201d](?:[ \t)\]}]{0,5}[-+*/;|&,]{1,3}|[ \t]{0,5}[)\]}]{1,5})[ \t]{0,10}"
            r"(?:" + _JS_SINKS + r")[ \t]{0,10}[(`]", _F), 0.9),
        ("probe call", re.compile(r"\b(alert|prompt|confirm)[ \t]{0,5}[(`][ \t]{0,5}(-?\d{1,12}|'[^'\n]{0,40}'|\"[^\"\n]{0,40}\"|"
                                  r"document\.(cookie|domain|location)|/[^/\n]{0,40}/(\.source)?|"
                                  r"String\.fromCharCode\([\d, ]{1,80}\))[ \t]{0,5}[)`]", _F), 0.85),
        ("qualified sink", re.compile(r"\b(window|self|top|parent|frames|globalThis|content)[ \t]{0,5}(\.[ \t]{0,5}|"
                                      r"\[[ \t]{0,5}['\"`])(" + _JS_SINKS + r"|open)\b", _F), 0.75),
        ("global bracket call", re.compile(r"\b(top|self|window|parent|frames|globalThis)[ \t]{0,5}\[[^\]\n]{1,80}\]"
                                           r"[ \t]{0,5}[(`]", _F), 0.9),
        ("constructor chain", re.compile(r"\[[ \t]{0,5}['\"`]constructor['\"`][ \t]{0,5}\]|"
                                         r"\.constructor[ \t]{0,5}\([ \t]{0,5}['\"`]", _F), 0.9),
        ("sink as a value", re.compile(
            r"\([ \t]{0,5}(alert|prompt|confirm|eval)[ \t]{0,5}\)[ \t]{0,5}[(`]|"
            r"[=,][ \t]{0,5}(alert|prompt|confirm|eval)[ \t]{0,5}[,;][ \t]{0,5}\w{1,20}[ \t]{0,5}[(`]|"
            r"\.(find|map|forEach|filter|some|every|call|apply|bind|then)[ \t]{0,5}\([ \t]{0,5}(alert|prompt|confirm|eval)"
            r"[ \t]{0,5}[),]", _F), 0.85),
        ("tagged template sink", re.compile(r"(?<![`\w])(alert|prompt|confirm|eval|Function)`[^`\s]{0,60}`", _F), 0.85),
        ("charcode obfuscation", re.compile(r"\bString[ \t]{0,5}\.[ \t]{0,5}fromCharCode[ \t]{0,5}\(", _F), 0.7),
        ("eval of page data", re.compile(r"\beval[ \t]{0,5}\([ \t]{0,5}(location|URL|name|atob|unescape|decodeURI\w*|"
                                         r"document\.(URL|location|referrer|cookie)|window\.name)\b", _F), 0.9),
        ("css script", re.compile(r"[:=][ \t]{0,10}expression[ \t]{0,10}\(|-moz-binding[ \t]{0,10}:|"
                                  r"\bbehavior[ \t]{0,10}:[ \t]{0,10}url[ \t]{0,10}\(", _F), 0.7),
        ("markup then sink", re.compile(r"<[a-z][\w:-]{0,30}[^<>]{0,200}>[^<]{0,100}\b(alert|prompt|confirm|eval)[ \t]{0,5}[(`]",
                                        _F), 0.75),
        ("sink in attribute", re.compile(r"<[a-z][\w:-]{0,30}\s[^<>]{0,300}?=[ \t]{0,5}[\"'`]?[^\"'`<>]{0,100}"
                                         r"\b(alert|prompt|confirm|eval)[ \t]{0,5}[(`]", _F), 0.85),
        ("mangled handler name", re.compile(r"<[^<>]{0,300}?[\s\"'/`\x00-\x1f]on[a-z]{3,}[!#$%&()*~+\-_.,:;?@\[/|\\\]^`]{1,40}=", _F), 0.85),
    ],
    "path_traversal": [
        ("dot-dot-slash", re.compile(r"\.\.[/\\]", _F), 0.85),
        ("sensitive file", re.compile(
            r"(^|[/\\])(etc[/\\](passwd|shadow|hosts|group)|proc[/\\](self|\d+)[/\\]|windows[/\\]win\.ini|"
            r"boot\.ini|\.ssh[/\\]|\.env\b|\.git[/\\]|\.aws[/\\])", _F), 0.9),
        ("null byte", re.compile(r"\x00"), 0.6),
        ("wrapper scheme", re.compile(r"^(file|php|zip|data|expect|phar)://", _F), 0.85),
        ("system path", re.compile(
            r"^\s*(/(etc|proc|root|boot/grub|var/(log|adm|mail|spool|lib/mysql)|usr/local/(etc|apache\d?)|apache\d?/logs|"
            r"opt/lampp)/|/\.(bash_profile|bashrc|cshrc|zshrc|profile|bash_history|mysql_history)\b|"
            r"[a-z]:[\\/]{0,2}(windows|winnt|boot\.ini|inetpub|program files|appserv|xampp|wamp|system32|apache)\b)", _F), 0.85),
        ("backslash dot-dot", re.compile(r"[/\\]\.\.[%/\\]", _F), 0.85),
        ("secret config file", re.compile(r"(^|[/\\])(\.htpasswd|\.htaccess|web\.config|wp-config\.php|\.bash_history|id_rsa|"
                                          r"shadow|master\.passwd|httpd\.conf|php\.ini|my\.cnf)\b", _F), 0.85),
        ("encoded dot-dot", re.compile(r"\.\.(%2f|%5c|2f|5c|%c0%af|%c1%9c)", _F), 0.85),
    ],
    "command_injection": [
        ("chained command", re.compile(_SEP + _HS + r"(" + _STRONG_CMDS + r")\b", _F), 0.9),
        ("chained word command", re.compile(_SEP + _HS + r"(" + _WORD_CMDS + r")(?=[ \t]{0,20}($|[;&|`#)\r\n]))", _C), 0.9),
        ("piped word command", re.compile(r"(&|\||`|\$\()" + _HS + r"(" + _WORD_CMDS + r")\b(?![ \t]{0,20}=)", _C), 0.85),
        ("separated word command", re.compile(r"[;\n]" + _HS + r"(" + _WORD_CMDS + r")[ \t](?![ \t]{0,20}=)", _C), 0.75),
        ("server-side include", re.compile(r"<!--[ \t]{0,20}#[ \t]{0,20}(?:include|exec|echo|config|fsize|flastmod|"
                                           r"printenv|set|if)\b", _F), 0.95),
        ("absolute program path", re.compile(_SEP + _HS + r"/(usr/)?(local/)?s?bin/\w+", _F), 0.9),
        ("shellshock", re.compile(r"\(\)[ \t]{0,10}\{[ \t]{0,10}:?[ \t]{0,10};?[ \t]{0,10}\}[ \t]{0,10};", _F), 0.97),
        ("reverse shell", re.compile(r"\b(nc|ncat|netcat)\b[^\n]{0,60}[ \t]-[a-z]{0,6}e[ \t]{1,10}(/bin/)?(ba|z|k|da)?sh\b|"
                                     r"/dev/(tcp|udp)/[\w.-]{1,64}/\d{1,5}|\b(ba)?sh[ \t]{1,10}-i[ \t]{0,10}[>&]", _F), 0.95),
        ("webshell drop", re.compile(r"<\?(php)?[^>]{0,200}\b(system|exec|passthru|shell_exec|popen|proc_open|eval|assert)"
                                     r"[ \t]{0,10}\([^)]{0,200}\$_(get|post|request|cookie)\b", _F), 0.95),
        ("shell flags", re.compile(r"\s-[a-zA-Z]{1,4}(\s|$)", _C), 0.4),
        ("file argument", re.compile(r"\s[\w./-]+\.(txt|conf|cfg|ini|env|log|key|pem|py|sh|db|sqlite|json|ya?ml|xml|php)\b", _F), 0.5),
        ("command substitution", re.compile(r"\$\([^()]{0,200}\)", _F), 0.85),
        ("backticks", re.compile(r"`[^`]{1,200}`", _F), 0.75),
        ("logical chaining", re.compile(r"(\|\||&&)\s*\w+", _F), 0.7),
    ],
    "ssti": [
        ("jinja expression", re.compile(r"\{\{(?=[^{}]{0,300}\}\})[\w\s.]{0,300}[^\w\s.{}]", _F), 0.85),
        ("template variable", re.compile(r"\{\{[ \t]{0,10}[\w.]{1,100}[ \t]{0,10}\}\}", _F), 0.4),
        ("jinja statement", re.compile(r"\{%[^%]{0,300}%\}", _F), 0.85),
        ("expression language", re.compile(r"[$#]\{.*?\}", _F), 0.5),
        ("arithmetic probe", re.compile(r"[$#]\{\s*\d+\s*[*+/-]\s*\d+\s*\}", _F), 0.85),
        ("python internals", re.compile(r"__(class|mro|subclasses|globals|builtins|init)__", _F), 0.9),
    ],
    "code_injection": [
        ("__import__", re.compile(r"__import__\s*\(", _F), 0.95),
        ("dangerous call", re.compile(r"\b(eval|exec|compile|getattr)\s*\(", _F), 0.6),
        ("nested code call", re.compile(r"\b(eval|exec)\s*\(\s*(compile|__import__|getattr|open|['\"])", _F), 0.9),
        ("file access", re.compile(r"\bopen\s*\([^)]*\)\s*\.\s*(read|write|readlines)\b", _F), 0.9),
        ("os access", re.compile(r"\bos\.(system|popen|exec\w*|environ)\b|\bsubprocess\.", _F), 0.85),
        ("python internals", re.compile(r"__(class|mro|subclasses|globals|builtins)__", _F), 0.9),
        ("log4shell", re.compile(r"\$\{\s*jndi\s*:", _F), 0.97),
        # PHP evaluates "{${phpinfo()}}" inside a double-quoted string that reaches eval or a template
        ("php complex syntax", re.compile(r"\{\$\{[ \t]{0,10}[a-z_]\w{0,40}[ \t]{0,10}\(|\{\$_(get|post|request|cookie)\[", _F), 0.9),
    ],
    "header_injection": [
        ("crlf set-cookie", re.compile(r"[\r\n][ \t]{0,10}set-cookie[ \t]{0,10}:", _F), 0.95),
        ("crlf framing header", re.compile(r"[\r\n][ \t]{0,10}(content-(length|type)|transfer-encoding|x-forwarded-\w+)[ \t]{0,10}:", _F), 0.85),
        ("crlf redirect header", re.compile(r"[\r\n][ \t]{0,10}(location|refresh)[ \t]{0,10}:", _F), 0.6),
    ],
    "xxe": [
        ("external entity", re.compile(r"<!ENTITY\s+%?\s*\w+\s+(SYSTEM|PUBLIC)\b", _F), 0.95),
        ("inline doctype", re.compile(r"<!DOCTYPE\s+\w+\s*\[", _F), 0.6),
    ],
    "format_string": [
        ("format directives", re.compile(r"(%[0-9$.]*[nsxXdpi]){5,}"), 0.85),
        ("write directive", re.compile(r"%\d*\$?n%|%n%n"), 0.85),
    ],
    "ssrf": [
        ("internal url", re.compile(
            r"^(https?|gopher|dict|ftp|file)://([^/@]*@)?(localhost|127\.|0\.0\.0\.0|0/|169\.254\.169\.254|\[::1?\]|10\.|"
            r"192\.168\.|172\.(1[6-9]|2\d|3[01])\.|metadata\.google\.internal)", _F), 0.85),
        ("obfuscated ip", re.compile(
            r"^(https?|gopher|dict|ftp)://([^/@]*@)?(\d{8,10}|0x[0-9a-f]{6,8}|0\d{1,3}\.\d|"
            r"\[[0-9a-f:]*:(ffff:)?(127|10|169\.254|192\.168|0)[.\d]*\]|\[0*(:0*)*:0*1?\])(:\d+)?(/|$)", _F), 0.85),
    ],
}

URL_HEADERS = {"referer", "origin"}

# Files no web app should serve (cf. OWASP CRS restricted extensions): backups, configs, VCS data.
PATH_PROBE = re.compile(
    r"\.(bak|backup|old|orig|inc|swp|save|sav|tmp|sql|dist|config|ini|log)(\.|$|/)|~$|"
    r"(^|/)(\.git|\.svn|\.hg|\.env|\.DS_Store|_vti_\w*|WEB-INF|META-INF)(/|$)", re.I)

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|wpscan|dirbuster|gobuster|ffuf|nuclei|havij|w3af|zgrab)", re.I
)


@dataclass
class Detection:
    attack_type: str
    score: float
    signals: list[str] = field(default_factory=list)
    value: str = ""
    location: str = ""
    param: str = ""
    classes: dict[str, float] = field(default_factory=dict)  # every attack class seen in this value


_IIS_U = re.compile(r"%u([0-9a-fA-F]{4})")


def _decode(value: str) -> str:
    out = value
    for _ in range(3):
        decoded = unquote_plus(_IIS_U.sub(lambda m: chr(int(m.group(1), 16)), out) if "%u" in out else out)
        if decoded == out:
            break
        out = decoded
    if "&" in out:
        out = html.unescape(out)
    if "\\x" in out or "\\u00" in out:  # \x27UNION, \u003cscript (JS and PHP string escapes)
        out = _ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), out)
    return out if out.isascii() else unicodedata.normalize("NFKC", out)  # fullwidth ＜script＞, small ﹨ ...


_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u00([0-9a-fA-F]{2})")

# Overlong UTF-8 (%c0%af is "/" to a lax decoder; %e0%80%ae, %f0%80%80%af ... are longer spellings) and the
# lead byte of one followed by a plain or broken byte (%c0%2f, %c1%1c, %c0%qf), as IIS-era decoders read them.
_OVERLONG = re.compile(r"[\xc0\xc1].|\xe0[\x80-\x9f][\x80-\xbf]|\xf0[\x80-\x8f][\x80-\xbf]{2}|"
                       r"\xf8[\x80-\x87][\x80-\xbf]{3}|\xfc[\x80-\x83][\x80-\xbf]{4}", re.S)
# Characters some servers and filesystems fold into path separators and dots (IIS "best fit" included).
_PATH_LOOKALIKE = str.maketrans({"\u2215": "/", "\u2044": "/", "\u29f8": "/", "\u2571": "/", "\uefc8": "/", "\uf025": "/",
                                 "\u2216": "/", "\u29f5": "/", "\u29f9": "/", "\u2572": "/", "\ufe68": "/", "\\": "/",
                                 "\u2024": ".", "?": "."})
_JUNK_ESCAPE = re.compile(r"(?:%%?[0-9a-z]{1,2})+", re.I)   # escapes no decoder could read: %qf, %bg%qf, %5%c
_NIBBLE = re.compile(r"%%([0-9a-fA-F]{2})%%([0-9a-fA-F]{2})")  # %%32%%66 is %2f once each half is decoded
_PATH_HINT = re.compile(r"%|\?|0x|\\|[^\x20-\x7e]")


def _overlong(m: re.Match) -> str:
    raw = m.group(0)
    if len(raw) == 2:
        low = ord(raw[1]) & 0x3F
        if low in (0x2E, 0x2F):
            return chr(low)                 # %c0%ae, %c0%af, %c1%af: decoders that keep the low six bits
        if 0x20 <= ord(raw[1]) < 0x80:
            return raw[1]                   # %c0%2f, %c0%5c: the lead byte is dropped
    value = ord(raw[0]) & (0x1F if len(raw) == 2 else 0x0F >> (len(raw) - 3))
    for c in raw[1:]:
        value = (value << 6) | (ord(c) & 0x3F)
    return chr(value) if value < 0x80 else raw


def path_skeleton(value: str) -> str | None:
    """The value as a lax path decoder could read it, for the traversal signatures only.

    `..%c0%af..%c0%afetc%c0%afpasswd`, `?.%u2216?.%u2216boot.ini` and `%c0.%c0.0x2fboot.ini` all walk up
    the tree on some server; read with ordinary URL decoding they are noise. None when nothing to unfold."""
    if not _PATH_HINT.search(value):
        return None
    out = _IIS_U.sub(lambda m: chr(int(m.group(1), 16)), value) if "%u" in value.lower() else value
    for _ in range(3):
        if "%%" in out:
            out = _NIBBLE.sub(lambda m: "%" + chr(int(m.group(1), 16)) + chr(int(m.group(2), 16)), out)
        decoded = unquote(out, encoding="latin-1")
        if decoded == out:
            break
        out = decoded
    out = _OVERLONG.sub(_overlong, out)
    try:  # what is left of the bytes is ordinary UTF-8 (Cyrillic search words), or noise
        out = out.encode("latin-1").decode("utf-8", errors="replace")
    except UnicodeEncodeError:
        pass  # already text: %u escapes or characters typed as they are
    out = unicodedata.normalize("NFKC", out) if not out.isascii() else out
    out = re.sub(r"0x2f|0x5c", "/", out, flags=re.I).replace("0x2e", ".").replace("0x2E", ".")
    out = _JUNK_ESCAPE.sub("/", out).translate(_PATH_LOOKALIKE)
    out = re.sub(r"[\x00-\x1f\x7f]", "", out).lower()
    return out


_DISGUISED_TRAVERSAL = re.compile(r"(\.\.+/[^/]{0,3}){2,}|\.\.+/(?:[^/]{0,3})(etc/(passwd|shadow|issue|hosts|group|motd)|"
                                  r"boot\.ini|win\.ini|system\.ini|windows/|winnt/|system32/|proc/self/)")

_HEX_LITERAL = re.compile(r"\b0x([0-9a-fA-F]{16,512})\b")


def _hex_text(value: str) -> list[str]:
    """SQL hex literals decoded (0x77616974666f72... is `waitfor ...`), as ASCII or UTF-16LE."""
    out = []
    for m in _HEX_LITERAL.finditer(value):
        digits = m.group(1)
        if len(digits) % 2:
            continue
        raw = bytes.fromhex(digits)
        if len(raw) >= 4 and raw[1::2].count(0) >= len(raw) // 2 - 1:
            raw = raw[0::2]
        text = raw.decode("latin-1")
        if sum(32 <= ord(c) < 127 for c in text) >= 0.9 * len(text):
            out.append(text)
    return out


def normalize(value: str) -> str:
    """Decoded value with SQL comment padding removed (UNION/**/SELECT) and escaped nulls made real."""
    out = _decode(value)
    if "/*" in out:
        out = re.sub(r"/\*.*?\*/", " ", out, flags=re.S)
    return out.replace("\\x00", "\x00").replace("\\0", "\x00")


def variants(value: str) -> set[str]:
    """The normalised value, plus versions with comments kept and null bytes dropped (each can hide a payload)."""
    raw = _decode(value)
    text = raw
    if "/*" in text:
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    if "\\" in text:
        text = text.replace("\\x00", "\x00").replace("\\0", "\x00")
    out = {text, raw}
    if "0x" in raw or "0X" in raw:
        out.update(_hex_text(raw))
    if "\\" in raw:  # al\\u0065rt, \74svg o\156load (JS string escapes), expr\65ssion (CSS escapes)
        out |= {_js_unescape(raw), _css_text(raw)}
    elif "/*" in raw:
        out.add(_css_text(raw))  # CSS drops comments outright: expr/**/ession is expression
    out |= _charset_tricks(value)
    if "\x00" in text or "\\0" in raw:
        out |= {text.replace("\x00", ""), raw.replace("\x00", "").replace("\\0", "")}
    return out


_JS_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-7]{1,3})|(.))", re.S)
_CSS_ESCAPE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t]?|\\(.)", re.S)
_UTF7_TAG = re.compile(r"\+AD[w4]-?|\+ADw|\+AD4")


def _codepoint(digits: str, base: int) -> str:
    n = int(digits, base)
    return chr(n) if 0 < n <= 0x10FFFF and not 0xD800 <= n <= 0xDFFF else ""


def _js_unescape(text: str) -> str:
    r"""What a JavaScript string literal means: \u0065, \u{65}, \x65, octal \145; \c is just c."""
    def one(m):
        if m.group(5) is not None:
            return m.group(5)
        if m.group(4) is not None:
            return _codepoint(m.group(4), 8)
        return _codepoint(m.group(1) or m.group(2) or m.group(3), 16)
    return _JS_ESCAPE.sub(one, text)


def _css_text(text: str) -> str:
    r"""What a stylesheet means: comments vanish, \65 is e."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return _CSS_ESCAPE.sub(lambda m: m.group(2) if m.group(2) is not None else _codepoint(m.group(1), 16), text)


def _charset_tricks(value: str) -> set[str]:
    r"""Charsets an old browser or a lax decoder may apply: UTF-7 (+ADw-script+AD4-) and US-ASCII with the
    high bit dropped (\xbcscript\xbe, shown as ¼script¾, is <script>)."""
    out = set()
    once = unquote(value)
    if _UTF7_TAG.search(once):
        try:
            out.add(once.encode("ascii", "ignore").decode("utf-7", "ignore"))
        except UnicodeError:
            pass
    if "%" in value or not value.isascii():
        latin = unquote_plus(value, encoding="latin-1")
        if "\xbc" in latin and "\xbe" in latin:
            out.add("".join(chr(ord(c) & 0x7F) if 0x80 <= ord(c) <= 0xFF else c for c in latin))
    return out


def score_value(value: str) -> tuple[str, float, list[str]]:
    """Best (attack_type, score, signals) for a single input value."""
    attack, score, signals, _ = score_all(value)
    return attack, score, signals


WINDOW = 8192   # long values are scored in overlapping windows: bounded time per window, nothing skipped
OVERLAP = 512


CACHED_LENGTH = 512   # real traffic repeats itself (the same browsers, paths, sort orders): remember short values


def score_all(value: str) -> tuple[str, float, list[str], dict[str, float]]:
    if len(value) <= CACHED_LENGTH:
        attack, score, signals, classes = _score_cached(value, libinjection.available())
        return attack, score, list(signals), dict(classes)  # copies: callers may change them
    return _score_all(value)


@functools.lru_cache(maxsize=32768)
def _score_cached(value: str, engine: bool) -> tuple[str, float, tuple[str, ...], tuple[tuple[str, float], ...]]:
    attack, score, signals, classes = _score_all(value)
    return attack, score, tuple(signals), tuple(classes.items())


def _score_all(value: str) -> tuple[str, float, list[str], dict[str, float]]:
    if len(value) > WINDOW:
        best: tuple[str, float, list[str], dict[str, float]] = ("", 0.0, [], {})
        merged: dict[str, float] = {}
        for start in range(0, len(value), WINDOW - OVERLAP):
            result = score_all(value[start:start + WINDOW])
            for k, v in result[3].items():
                merged[k] = max(merged.get(k, 0.0), v)
            if result[1] > best[1]:
                best = result
        return best[0], best[1], best[2], merged
    texts = variants(value)
    skeleton = path_skeleton(value)
    paths = texts | {skeleton} if skeleton and skeleton not in texts else texts
    best: tuple[str, float, list[str]] = ("", 0.0, [])
    classes: dict[str, float] = {}
    for attack, signals in SIGNATURES.items():
        pool = paths if attack == "path_traversal" else texts
        hits = [(name, w) for name, pattern, w in signals if any(pattern.search(t) for t in pool)]
        if attack == "path_traversal" and paths is not texts and _DISGUISED_TRAVERSAL.search(skeleton):
            hits.append(("disguised dot-dot", 0.85))
        if not hits:
            continue
        miss = 1.0
        for _, w in hits:
            miss *= 1.0 - w
        score = round(1.0 - miss, 3)
        classes[attack] = score
        if score > best[1]:
            best = (attack, score, [name for name, _ in hits])
    best = crs.score(paths, classes, best)
    if libinjection.available():
        best = _second_opinion(texts, classes, best)
    return best[0], best[1], best[2], classes


LIBINJECTION_WEIGHT = 0.9
WEAK_WEIGHT = 0.6        # these block only together with a signature:
ARITHMETIC = set("1&o()")  # numbers and logic alone ("2 < 3 and 5 > 4" is 1&1, like "1 and 1=1");
SHORT_FINGERPRINT = 3      # short fingerprints that ordinary text with quotes produces ("x' or 'y" is s&s,
                           # "'-'" is sos); the classic tautologies are longer (s&sos, 1UE1)


_PLAIN = re.compile(r"[\w.@-]*")  # one bare token: nothing for a SQL or HTML tokenizer to find


def _second_opinion(texts, classes: dict[str, float], best: tuple[str, float, list[str]]):
    """libinjection's verdict joins the signature score as one more independent signal."""
    texts = [t for t in texts if not _PLAIN.fullmatch(t)]
    if not texts:
        return best
    # Every decoded form is asked (in a fixed order: which form answered first must not change the verdict);
    # the strongest fingerprint wins.
    found = [(fp, t) for t in sorted(texts) for ok, fp in (libinjection.is_sqli(t),) if ok]
    strong = [(fp, t) for fp, t in found if not _weak_sqli(fp, t)]
    sqli = (strong or found or [(None, "")])[0][0]
    xss = any(libinjection.is_xss(t) for t in texts)
    for attack, hit, signal in (("sqli", sqli is not None, f"libinjection sqli {sqli}"),
                                ("xss", xss, "libinjection xss")):
        if not hit:
            continue
        if attack == "sqli":
            weak = not strong
        else:  # outside a tag (`style=color:red`, `x onerror=y`) the HTML tokenizer guesses at attributes
            weak = not any("<" in t for t in texts)
        weight = WEAK_WEIGHT if weak else LIBINJECTION_WEIGHT
        score = round(1.0 - (1.0 - classes.get(attack, 0.0)) * (1.0 - weight), 3)
        classes[attack] = score
        signals = (best[2] + [signal]) if best[0] == attack else [signal]
        if score > best[1] or best[0] == attack:
            best = (attack, max(score, best[1]), signals)
    return best


def _weak_sqli(fingerprint: str, text: str) -> bool:
    """A bare probe ('-' or "&") is short; the same fingerprint inside prose is not. A value that *starts*
    with a statement ("SELECT * FROM table is a SQL command", asked in a support form) breaks out of no
    quote and no number: it is SQL only for an app that runs whatever it is sent."""
    if set(fingerprint) <= ARITHMETIC or (len(fingerprint) <= SHORT_FINGERPRINT and len(text.strip()) > 8):
        return True
    return fingerprint.startswith("E") and text.lstrip()[:1].isalpha()


REASSEMBLED = {"query", "form"}


def reassembled(inputs: list[tuple[str, str, str]], relaxed: set[str]) -> list[tuple[str, str, str]]:
    """Values a framework rebuilds from repeated parameters (HTTP parameter pollution).

    `?id=5/*&id=*/UNION/*&id=*/SELECT...` is harmless one value at a time, but ASP.NET and many
    hand-written handlers join repeats with ',' (giving `5/*,*/UNION/*,*/SELECT`), and others
    concatenate them. Each repeated name is also scored in both joined forms."""
    groups: dict[tuple[str, str], list[str]] = {}
    for location, name, value in inputs:
        if location in REASSEMBLED and name.lower() not in relaxed:
            groups.setdefault((location, name), []).append(value)
    out = []
    for (location, name), values in groups.items():
        if len(values) > 1:
            out.append((location, f"{name}[joined]", ",".join(values)))
            out.append((location, f"{name}[concat]", "".join(values)))
    return out


def analyze(inputs: list[tuple[str, str, str]], threshold: float = 0.8,
            relaxed: set[str] | None = None, relaxed_threshold: float = 0.97,
            ignore: dict[str, frozenset[str]] | None = None) -> Detection | None:
    """Return the strongest detection across all request inputs, if any crosses its threshold.

    `ignore` maps a field name to attack classes that are normal content there (a site policy:
    HTML in a WordPress post body written by a signed-in editor); "*" means every class."""
    relaxed = relaxed or set()
    ignore = ignore or {}
    strongest: Detection | None = None
    for location, name, value in [*inputs, *reassembled(inputs, relaxed)]:
        if not value:
            continue
        skip = ignore.get(name) if location in ("query", "form", "json") else None
        if skip and "*" in skip:
            continue
        if location == "header" and name.lower() == "user-agent" and SCANNER_AGENTS.search(value):
            det = Detection("recon", 0.95, ["scanner user-agent"], value, location, name)
        elif location == "path" and PATH_PROBE.search(value):
            det = Detection("recon", 0.85, ["backup, config or repository file probe"], value, location, name)
        elif location == "path" and (restricted := crs.restricted_path(value)):
            det = Detection("recon", 0.85, [f"OWASP CRS restricted file {restricted}"], value, location, name)
        else:
            attack, score, signals, classes = score_all(value)
            if location == "header" and name.lower() in URL_HEADERS and attack == "ssrf":
                # Referer/Origin are URLs of the site itself (http://localhost:8080/... in development):
                # an internal address there is normal, not a server-side request forgery.
                classes.pop("ssrf", None)
                if not classes:
                    continue
                attack = max(classes, key=classes.get)
                score, signals = classes[attack], [f"{attack} in {name}"]
            if skip:
                classes = {k: v for k, v in classes.items() if k not in skip}
                if not classes:
                    continue
                if attack in skip:
                    attack = max(classes, key=classes.get)
                    score, signals = classes[attack], [f"{attack} in {name}"]
            if not attack:
                continue
            det = Detection(attack, score, signals, value, location, name, classes)
        limit = relaxed_threshold if name.lower() in relaxed else threshold
        if det.score >= limit and (strongest is None or det.score > strongest.score):
            strongest = det
    return strongest
