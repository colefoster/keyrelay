"""Find literal credentials in shell commands, file text, and Claude Code settings. Standard library only.

Used by `keyrelay audit` and by the plugin's PreToolUse guard (hooks/guard_secrets.py). Results are offsets and
fixed rule names; nothing here returns, logs, or fingerprints a secret. Precision matters more than recall: a
guard that blocks ordinary commands gets uninstalled, so a value needs a known provider format or a credential
context (a password flag, an auth header, a secret-named variable) before it counts.
"""

import base64
from collections import Counter
import json
import math
import os
import re
import shlex

__all__ = ["findings", "preview", "printable", "env_finding", "scan_settings", "secret_paths"]


def _token(expression):
    # A provider prefix inside a longer identifier, or a truncated value, is not a match.
    return re.compile(r"(?<![A-Za-z0-9_-])(?:" + expression + r")(?![A-Za-z0-9_-])")


PROVIDERS = (
    ("aws-access-key-id", _token(r"(?:AKIA|ASIA)[A-Z0-9]{16}")),
    ("github-token", _token(r"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})")),
    ("gitlab-token", _token(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("npm-token", _token(r"npm_[A-Za-z0-9]{36}")),
    ("anthropic-key", _token(r"sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{40,160}")),
    ("openrouter-key", _token(r"sk-or-v1-[a-f0-9]{64}")),
    ("openai-key", _token(r"sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{40,240}|[A-Za-z0-9]{48})")),
    ("stripe-key", _token(r"(?:sk|rk)_live_[A-Za-z0-9]{24,200}")),
    ("slack-token", _token(r"xox[baprs]-[0-9]{10,13}-(?:[0-9]{10,13}-){1,2}[A-Za-z0-9]{24,64}")),
    ("slack-app-token", _token(r"xapp-[0-9]-[A-Z0-9]{10,16}-[0-9]{10,16}-[a-z0-9]{32,64}")),
    ("supabase-token", _token(r"sbp_[a-f0-9]{40}")),
    ("google-api-key", _token(r"AIza[A-Za-z0-9_-]{35}")),
    ("huggingface-token", _token(r"hf_[A-Za-z]{34}")),
    ("sendgrid-key", _token(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}")),
    ("jwt", _token(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}")),
    ("private-key", re.compile(
        r"-----BEGIN (?P<label>(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY)-----"
        r"[\s\S]*?(?:-----END (?P=label)-----|(?=-----BEGIN )|\Z)")),
)

# Shell contexts where the next word is a credential. Each pattern's "value" group is the secret.
_Q = r"""(?P<q>['"])?"""
_V = r"""(?P<value>(?(q)[^\s'"]|[^\s'"`;|&<>])[^\s'"`;|&<>]*)"""
# Pagination and idempotency tokens (--next-token, --next-page-token, --client-token <uuid>) are not credentials.
PAGING_WORDS = "next|starting|page|pagination|continuation|continue|change|sequence|idempotency|client-request|client"
COMMAND = (
    # PGPASSWORD=x psql, MYSQL_PWD=x mysql, SSHPASS=x, REDISCLI_AUTH=x
    ("password-variable", re.compile(r"(?<![\w$])(?:PGPASSWORD|MYSQL_PWD|SSHPASS|REDISCLI_AUTH)=" + _Q + _V)),
    ("sshpass", re.compile(r"\bsshpass\s+(?:-[A-Za-oq-z]\S{0,40}\s+){0,8}-p\s*" + _Q + _V)),
    # Bounded gaps: an unbounded lazy gap is re-scanned from every "mysql" word (quadratic on long input).
    ("mysql-password", re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^|;&\n]{0,200}?\s-p" + _Q + _V)),
    ("redis-password", re.compile(r"\bredis-cli\b[^|;&\n]{0,200}?\s-a\s+" + _Q + _V)),
    # Not a bare --secret: docker build --secret id=...,src=... is the safe pattern.
    ("password-flag", re.compile(r"(?<![\w-])--(?!(?:[a-z]+-){0,4}(?:" + PAGING_WORDS + r")-token(?![\w-]))(?:[a-z]+-)*(?:password|passwd|token|api-key|apikey|client-secret)(?:=|\s+)" + _Q + _V, re.I)),
    # Only for HTTP clients: docker -u, chown-style user:group pairs elsewhere are not logins.
    ("basic-auth", re.compile(r"(?<![\w:.-])(?:curl|wget|xh|https?)(?=\s)(?:(?!&&)[^|;\n]){0,300}?(?<![\w-])(?:-u\s*|--user(?:=|\s+))" + _Q
                              + r"(?P<user>[^\s:'\"]+):(?P<value>[^\s'\"`;|&<>]+)")),
)
COMMAND_RULES = {rule for rule, _ in COMMAND}
# Header and URL contexts apply to commands and to file text.
CONTEXT = (
    ("auth-header", re.compile(r"(?i)\bauthorization\s*:\s*(?:bearer|basic|token|bot)\s+(?P<value>[^\s'\"`;|&<>,]+)")),
    ("api-key-header", re.compile(r"(?i)(?<![\w-])(?:x-[a-z0-9-]*?(?:api-?key|auth-?token|access-?token|token)|api-?key|private-token)\s*:\s*(?P<q>['\"]?)(?P<value>[^\s'\"`;|&<>,]+)")),
    ("url-password", re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://(?P<user>[^\s:/@'\"]*):(?P<value>[^\s@/'\"]+)@[^\s'\"]")),
)
# NAME=value / "name": "value" for secret-looking names. Unbounded match, capped later, avoids backtracking.
ASSIGNMENT = re.compile(
    r"(?<![\w.-])(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,80})[\"']?\s*[:=]\s*"
    r"[\"']?(?P<value>[A-Za-z0-9_+/=.\-]{24,})(?![A-Za-z0-9_+/=.\-])")
SECRET_NAME = re.compile(
    r"(?:^|[_.-])(?:api[_-]?key|(?:access|auth|api|client|bearer|refresh|session)[_-]?(?:token|secret|key)|"
    r"secret(?:_access_key|_key)?|token|password|passwd|pwd|private[_-]?key)$", re.I)
PASSWORD_NAME = re.compile(r"(?:^|[_.-])(?:password|passwd|pwd)$|^(?:PGPASSWORD|MYSQL_PWD|SSHPASS|REDISCLI_AUTH)$", re.I)
TOKEN_VALUE = re.compile(r"[A-Za-z0-9_+/=.\-]{24,512}\Z")
HEX = re.compile(r"[0-9a-fA-F]+\Z")
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
# Values that are not literal secrets: references, templates, prompts, redaction markers, paths.
REFERENCE = re.compile(r"^(?:\$|%|\{\{|<|\[|\*|-|/|~|\.\.?/|@|(?:op|fileb?)://|env:)|^[A-Z_]+$")
PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|_+|0+|1234\d*|pass(?:word)?\d*|passwd|secret|changeme|change[_-]?me|example\w*|test|testing|"
    r"dummy|fake|sample|placeholder|redacted|hidden|none|null|undefined|root|admin|postgres|mysql|redis|guest|"
    r"default|letmein|qwerty|demo|pwd|token|apikey|api[_-]?key|your[_-]\S*|my[_-]\S*|<.*>|.*example.*|.*placeholder.*)$")


ARN_BEFORE = re.compile(r"arn:[\w-]+:secretsmanager:[\w-]*:\d*:\Z")
PLACEHOLDER_WORD = re.compile(r"(?i)example|placeholder|dummy|changeme|redacted|xxxx|your[_-]|<[a-z_-]+>")


def entropy(value):
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values())


CODE_REFERENCE = re.compile(r"[A-Za-z_$][A-Za-z_$]*(?:\.[A-Za-z_$][A-Za-z_$]*)+,?")
# ghp_xxxxxxxx..., sk_live_000000...: a run of one character marks a placeholder.
REPEATED = re.compile(r"(.)\1{7,}")


def literal(value, minimum=4, code=True):
    """Whether a context value is a real literal rather than a reference, placeholder, or prompt."""
    value = value.strip("'\"")
    if len(value) < minimum or REFERENCE.search(value) or PLACEHOLDER.match(value) or PLACEHOLDER_WORD.search(value):
        return False
    # base64(user:pass), getToken(), config[key], and process.env.API_KEY are code, not a value.
    if (code and (any(c in value for c in "()[]") or CODE_REFERENCE.fullmatch(value))) or REPEATED.search(value):
        return False
    return len(set(value)) > 2


def high_entropy(value):
    # process.env.GITHUB_TOKEN and settings.SECRET_KEY are code that reads a secret, not a secret.
    return (bool(TOKEN_VALUE.fullmatch(value)) and not HEX.fullmatch(value) and not UUID.fullmatch(value)
            and not CODE_REFERENCE.fullmatch(value) and entropy(value) >= 4.0 and literal(value))


def public_jwt(token):
    """Supabase anon keys and similar are JWTs meant to be public: role anon, no secret in them."""
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return isinstance(claims, dict) and claims.get("role") == "anon"
    except Exception:  # noqa: BLE001 - deep nesting raises RecursionError; an unreadable token still counts.
        return False


def _example(text, start, end):
    # Published documentation keys (AKIAIOSFODNN7EXAMPLE and friends) say so in the value.
    return "EXAMPLE" in text[start:end].upper()


PEM_HEAD = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
PEM_BODY = re.compile(r"[A-Za-z0-9+/=\s\\:,.-]*")
KEY_MATERIAL = re.compile(r"[A-Za-z0-9+/=]{40}")


def pem_end(m):
    """End offset of a private key match that holds key material, else 0. A header with no body (grep, sed) is not a key."""
    block = m.group(0)
    head = PEM_HEAD.match(block).end()
    footer = block.rfind("-----END ")
    if footer > head and block.endswith("-----"):
        return m.end() if KEY_MATERIAL.search(block, head, footer) else 0
    body = PEM_BODY.match(block, head).group(0)
    return m.start() + head + len(body) if KEY_MATERIAL.search(body) else 0


def findings(text, kind="command"):
    """Spans (start, end, rule) of literal credentials in text. kind is "command" (a shell line) or "file"."""
    if not isinstance(text, str) or not text:
        return []
    found = []
    for rule, pattern in PROVIDERS:
        for m in pattern.finditer(text):
            if rule == "private-key":
                end = pem_end(m)
                if not end or _example(text, m.start(), end):
                    continue
                found.append((m.start(), end, rule))
                continue
            if (_example(text, *m.span()) or (rule not in ("private-key", "jwt") and REPEATED.search(m.group(0)))
                    or (rule == "jwt" and public_jwt(m.group(0)))):
                continue
            found.append((m.start(), m.end(), rule))
    contexts = CONTEXT + (COMMAND if kind == "command" else ())
    for rule, pattern in contexts:
        for m in pattern.finditer(text):
            start, value = m.start("value"), m.group("value")
            quote = m.groupdict().get("q")
            if quote:
                # A quoted value runs to its closing quote, spaces and shell symbols included.
                close = text.find(quote, start)
                value = text[start:close] if close > start else text[start:]
            # Ports (3306, 3306:3306) and numeric ids are not passwords.
            if rule in ("mysql-password", "redis-password", "sshpass", "basic-auth", "url-password") and re.fullmatch(r"[\d.:]+(?:/(?:tcp|udp|sctp))?", value):
                continue
            # docker -u www-data:www-data is a user and group, not a login.
            if "user" in m.groupdict() and value == m.group("user"):
                continue
            minimum = 8 if rule in ("password-flag", "auth-header", "api-key-header") else 4
            if literal(value, minimum, code=rule not in COMMAND_RULES and rule != "url-password") and not _example(text, start, start + len(value)) and not public_jwt(value):
                found.append((start, start + len(value), rule))
    for m in ASSIGNMENT.finditer(text):
        name, value = m.group("name"), m.group("value")
        if name.lower() == "secret" and ARN_BEFORE.search(text[max(0, m.start("name") - 80):m.start("name")]):
            continue
        if (SECRET_NAME.search(name) and high_entropy(value) and not _example(text, *m.span("value"))
                and not public_jwt(value)):
            found.append((*m.span("value"), "secret-assignment"))
    # Keep the outermost span where rules overlap (a PEM block over an assignment inside it).
    selected = []
    for start, end, rule in sorted(found, key=lambda item: (item[0], -item[1])):
        if selected and start < selected[-1][1]:
            continue
        selected.append((start, end, rule))
    return selected


def env_finding(name, value):
    """Rule name when an environment entry (settings.json "env") holds a literal secret, else None."""
    if not isinstance(name, str) or not isinstance(value, str):
        return None
    spans = findings(value, "file")
    if spans:
        return spans[0][2]
    # "Bearer ${GITHUB_TOKEN}" and "key-${KEY}" are filled in later, not literals.
    if EXPANSION.search(value):
        return None
    # An env value is never code, so brackets and parentheses do not excuse it.
    if PASSWORD_NAME.search(name) and literal(value, 6, code=False):
        return "secret-env"
    if SECRET_NAME.search(name) and (high_entropy(value) or (literal(value, 16) and entropy(value) >= 3.5)):
        return "secret-env"
    return None


def mask_value(value):
    """A preview that cannot be used: a short known prefix at most, never the end of the value."""
    prefix = ""
    if len(value) >= 20:
        m = re.match(r"(?:sk-ant-|sk-proj-|sk-or-v1-|github_pat_|gh[pousr]_|glpat-|npm_|sbp_|xox[baprs]-|AKIA|ASIA|AIza|hf_|SG\.|eyJ|sk_live_|rk_live_|sk-)", value)
        prefix = m.group(0) if m else ""
    return prefix + "****(%d chars)" % len(value)


def printable(text):
    """Escape control and format characters so a file or key name cannot rewrite the terminal."""
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) if ord(c) < 256 else "\\u%04x" % ord(c)
                   for c in (text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")))


def _program(text, spans):
    """The basename of a shell line's command word when it is a known program (PROGRAMS), else ""."""
    try:
        words = shlex.split(text[:512])
    except ValueError:
        return ""
    for word in words:
        if re.match(r"[A-Za-z_]\w*=", word):
            continue
        # Only the basename: a directory part (/opt/<token>/psql) is not checked by any rule.
        name = os.path.basename(word)
        return name if name in PROGRAMS else ""
    return ""


PREVIEW_MAX = 5


def preview(text, spans, wrapper="%s", command=True):
    """The program name (commands only, and only a known program's basename) and each finding as
    ****(N chars). Nothing else from text is shown, so neither a found value nor a second secret the rules
    missed can appear."""
    program = _program(text, spans) if command else ""
    parts = [mask_value(text[start:end]) for start, end, _ in spans[:PREVIEW_MAX]]
    if len(spans) > PREVIEW_MAX:
        parts.append("(+%d more)" % (len(spans) - PREVIEW_MAX))
    body = (program + " " if program else "") + "... " + " ... ".join(parts) + " ..."
    return printable(wrapper % body)


RULE_TOOLS = frozenset("Bash Read Edit Write MultiEdit NotebookEdit WebFetch WebSearch Glob Grep Task Skill SlashCommand".split())
PROGRAMS = frozenset("""psql pg_dump pg_restore mysql mysqldump mysqladmin mariadb redis-cli mongosh sqlite3 curl wget http https xh ssh scp
sftp sshpass rsync git gh glab npm npx pnpm yarn node deno bun pip pip3 python python3 uv docker podman kubectl helm terraform aws gcloud az
doppler vault claude env export sudo sh bash zsh echo cat make""".split())
RULE_TOOL = re.compile(r"^(?P<tool>[A-Za-z_][\w-]*)\((?P<body>.*)\)$", re.S)


# MCP server "headers" that carry a credential, and argv shapes that name one.
SECRET_HEADER = re.compile(r"(?i)(?:proxy-)?authorization|x-[a-z0-9-]*?(?:api-?key|auth-?token|access-?token|token|secret)|"
                           r"api-?key|private-token")
EXPANSION = re.compile(r"\$\{|\$\(|\$[A-Za-z_]|%[A-Za-z_]+%|\{\{")
AUTH_SCHEME = re.compile(r"(?i)(?:bearer|basic|token|bot)\s+")
ARG_FLAG = re.compile(r"--?(?P<name>[A-Za-z][\w-]{0,80})(?:=(?P<value>.+))?", re.S)
ARG_ENV = re.compile(r"(?P<name>[A-Za-z_]\w{0,80})=(?P<value>.+)", re.S)
PAGING_FLAG = re.compile(r"(?:^|[_-])(?:" + PAGING_WORDS + r")[_-]token$", re.I)
# sh -c, bash -lc, pwsh -Command: the next argument is a shell command, so the command rules apply to it.
SHELL_FLAGS = ("c", "lc", "ic", "Command")
# A flag or variable name is echoed in a preview only when it cannot be a token: letter words and separators.
SHOWN_NAME = re.compile(r"[a-z]{1,16}(?:-[a-z]{1,16}){0,5}|[A-Z]{1,16}(?:_[A-Z]{1,16}){0,5}")


def header_finding(name, value):
    """Rule name when an MCP server header (Authorization, X-API-Key, ...) holds a literal secret, else None."""
    if not isinstance(name, str) or not isinstance(value, str):
        return None
    spans = findings(value, "file")
    if spans:
        return spans[0][2]
    # A header value is never code; ${VAR} expansion is a reference and passes.
    value = value.strip()
    if EXPANSION.search(value):
        return None
    scheme = AUTH_SCHEME.match(value)
    # X-CSRF-Token and X-XSRF-Token are per-session anti-forgery values, not credentials.
    if SECRET_HEADER.fullmatch(name.strip()) and not re.search(r"(?i)[cx]srf", name) and literal(value[scheme.end() if scheme else 0:], 8, code=False):
        return "auth-header" if "authorization" in name.lower() else "api-key-header"
    return None


def arg_contexts(items):
    """{index: (name, value, form)} for argv elements that are a flag's value (--api-key X, --token=X) or NAME=X.
    form shows the name around the masked value: "--%s ", "--%s=", or "%s="."""
    contexts = {}
    for index, item in enumerate(items):
        if not isinstance(item, str):
            continue
        flag = ARG_FLAG.fullmatch(item)
        if flag:
            dashes = item[:flag.start("name")]
            if flag.group("value") is not None:
                contexts[index] = (flag.group("name"), flag.group("value"), dashes + "%s=")
            elif index + 1 < len(items) and isinstance(items[index + 1], str) and not items[index + 1].startswith("-"):
                contexts[index + 1] = (flag.group("name"), items[index + 1], dashes + "%s ")
            continue
        # docker run -e NAME=value: replaces the context the -e before it set, but not a shell -c script's.
        assignment = ARG_ENV.fullmatch(item)
        if assignment and contexts.get(index, ("",))[0] not in SHELL_FLAGS:
            contexts[index] = (assignment.group("name"), assignment.group("value"), "%s=")
    return contexts


def arg_finding(name, value):
    """Rule name when an argv value is a literal secret by its flag or variable name, else None."""
    if PAGING_FLAG.search(name):
        return None
    return env_finding(name.replace("-", "_"), value)


def secret_paths(node, path="", parent=None):
    """Yield (json_path, text, context) for every string in a settings document worth scanning. context is None,
    ("env", name), ("header", name), or ("arg", name, value, form) for an "args" element that holds a flag's
    value or NAME=value (see arg_contexts)."""
    if isinstance(node, dict):
        for key, value in node.items():
            child = "%s.%s" % (path, key) if path else str(key)
            if parent in ("env", "headers") and isinstance(value, str):
                yield child, value, ("env" if parent == "env" else "header", key)
            else:
                yield from secret_paths(value, child, key)
    elif isinstance(node, list):
        contexts = arg_contexts(node) if parent == "args" else {}
        for index, value in enumerate(node):
            child = "%s[%d]" % (path, index)
            if index in contexts and isinstance(value, str):
                yield child, value, ("arg",) + contexts[index]
            else:
                yield from secret_paths(value, child)
    elif isinstance(node, str):
        yield path, node, None


def scan_settings(document):
    """Findings in a parsed settings document: dicts with path, rule, preview. Never the raw value."""
    results = []
    for path, text, context in secret_paths(document):
        if context and context[0] in ("env", "header"):
            name = context[1]
            rule = (env_finding if context[0] == "env" else header_finding)(name, text)
            if rule:
                shown = "%s=%s" if context[0] == "env" else "%s: %s"
                results.append({"path": printable(path), "rule": rule, "count": 1,
                                "preview": printable(shown % (name, mask_value(text)))})
            continue
        if context and not findings(text, "file"):
            # An argv value found by its flag or variable name; anything else in it is left to the scan below.
            name, value, form = context[1:]
            rule = arg_finding(name, value)
            if rule:
                label = form % (name if SHOWN_NAME.fullmatch(name) else "...")
                results.append({"path": printable(path), "rule": rule, "count": 1,
                                "preview": printable(label + mask_value(value))})
                continue
        # A permission rule is Tool(body); a Bash body is a shell command, anything else is plain text.
        m = RULE_TOOL.match(text)
        wrap = "%s", text
        if m:
            # Scan the rule's body so the closing parenthesis is not read as part of a value.
            tool = m.group("tool")
            wrap = (tool if tool in RULE_TOOLS else "Tool") + "(%s)", m.group("body")
        shell = context and context[0] == "arg" and context[1] in SHELL_FLAGS
        kind = "command" if (m and m.group("tool") == "Bash") or path.endswith(("apiKeyHelper", "command")) or shell else "file"
        spans = findings(wrap[1], kind)
        if spans:
            rules = ", ".join(sorted({rule for _, _, rule in spans}))
            results.append({"path": printable(path), "rule": rules, "count": len(spans),
                            "preview": preview(wrap[1], spans, wrap[0], kind == "command")})
    return results
