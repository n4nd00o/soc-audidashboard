"""Client-side redaction of secrets and personal data (LGPD) from findings."""

import re
import unicodedata

from audidash_core.findings import Finding

MAX_EVIDENCE_CHARS = 2000
_TRUNCATED_SUFFIX = "…[truncated]"
_MAX_TITLE_CHARS = 200
_EMPTY_TITLE = "(untitled)"
_INPUT_MARGIN = 2
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]+")
# Between a secret's key and its value: optional closing quote (JSON), then = or :.
# Values already redacted are left alone so earlier, more specific tokens survive.
_SEPARATOR = r"""(["']?\s*[=:]\s*)(?!\[REDACTED:)"""
# A quoted secret value is redacted whole; each rule appends its unquoted alternatives.
_QUOTED = r"""(?:"[^"\r\n]{0,1024}"|'[^'\r\n]{0,1024}'"""

# (pattern, replacement) applied in order; private keys first so their body
# is not partially matched by later patterns.
_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            # Unterminated blocks (e.g. truncated output) are redacted to the end.
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        "[REDACTED:private_key]",
    ),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:aws_access_key]"),
    (
        re.compile(r"aws_secret_access_key\s*[=:]\s*\S+", re.IGNORECASE),
        "[REDACTED:aws_secret]",
    ),
    # URI userinfo: scheme://user:password@host (user may be empty: redis://:pw@host).
    (
        re.compile(r"(?<=[A-Za-z0-9])(://[^:/@\s]{0,256}):[^@\s/]{1,1024}@"),
        r"\1:[REDACTED:password]@",
    ),
    # Well-known token formats (GitHub, Slack, Stripe).
    (
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{8,255}|github_pat_[A-Za-z0-9_]{8,255}"
            r"|xox[baprs]-[A-Za-z0-9-]{8,255}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,255})"
        ),
        "[REDACTED:token]",
    ),
    # Passwords: quoted values whole, ";"-terminated (connection strings) up to ";".
    (
        re.compile(
            r"(?<![A-Za-z0-9])(password|passwd|pwd)"
            + _SEPARATOR
            + _QUOTED
            + r"""|[^;\s"'][^;\r\n"']{0,255}(?=;)|[^;\s]+)""",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED:password]",
    ),
    # "senha:" is ordinary prose in Portuguese, so only "senha=" and the JSON key count.
    (
        re.compile(
            r"""(?<![A-Za-z0-9])(senha)(["']\s{0,8}:\s{0,8}|\s{0,8}=\s{0,8})(?!\[REDACTED:)"""
            + _QUOTED
            + r"""|[^;\s"']+)""",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED:password]",
    ),
    # Command-line options: "--password value".
    (
        re.compile(
            r"(?<![A-Za-z0-9-])(--?(?:password|passwd|senha))(\s{1,8})(?!\[REDACTED:|-)\S{1,1024}",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED:password]",
    ),
    (
        re.compile(
            r"\b(Authorization[\"']?\s{0,8}:\s{0,8}[\"']?)Basic\s{1,8}[A-Za-z0-9+/=_-]+",
            re.IGNORECASE,
        ),
        r"\1[REDACTED:basic]",
    ),
    # Generic key=value / key: value secrets (query strings, env files, JSON).
    (
        re.compile(
            r"(?<![A-Za-z0-9])(access[_-]?token|refresh[_-]?token|session[_-]?token|secret[_-]?access[_-]?key|client[_-]?secret"
            r"|api[_-]?key|token|secret)" + _SEPARATOR + _QUOTED + r"""|[^&;\s"']+)""",
            re.IGNORECASE,
        ),
        r"\1\2[REDACTED:token]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{1,2000}\.[A-Za-z0-9_-]{1,2000}\.[A-Za-z0-9_-]{1,2000}"),
        "[REDACTED:jwt]",
    ),
    (
        re.compile(r"\b(AccountKey|SharedAccessKey)=[^;\s]+", re.IGNORECASE),
        r"\1=[REDACTED:azure_key]",
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE), "[REDACTED:bearer]"),
    # CPF: punctuated, or a standalone 11-digit token (not inside longer digit runs).
    (re.compile(r"(?<![0-9])[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}(?![0-9])"), "[REDACTED:cpf]"),
    (re.compile(r"\b[0-9]{11}\b"), "[REDACTED:cpf]"),
    (
        re.compile(r"(?<![0-9])[0-9]{2}\.?[0-9]{3}\.?[0-9]{3}/[0-9]{4}-?[0-9]{2}(?![0-9])"),
        "[REDACTED:cnpj]",
    ),
    (
        re.compile(
            r"\b(RG\s{0,4}(?:n[º°o]\.?)?\s{0,4}:?\s{0,4})[0-9]{1,2}\.?[0-9]{3}\.?[0-9]{3}-?[0-9Xx]\b"
        ),
        r"\1[REDACTED:rg]",
    ),
]
_PHONE_RULES: list[tuple[re.Pattern[str], str]] = [
    # Brazilian phones: "(11) 98765-4321", "+55 11 987654321", "11 98765-4321", "5511987654321".
    (re.compile(r"\([0-9]{2}\)\s?(?:9\s?)?[0-9]{4}[-.\s]?[0-9]{4}(?![0-9])"), "[REDACTED:phone]"),
    (
        re.compile(r"(?<![0-9.,:-])[1-9][1-9]\s9\s?[0-9]{4}[-\s][0-9]{4}(?![0-9])"),
        "[REDACTED:phone]",
    ),
    (re.compile(r"(?<![0-9])55[1-9][1-9]9[0-9]{8}(?![0-9])"), "[REDACTED:phone]"),
    (re.compile(r"\+55\s?[0-9]{2}\s?9?[0-9]{4}-?[0-9]{4}(?![0-9])"), "[REDACTED:phone]"),
]

# E-mail addresses: \w plus combining accents covers international ones, composed or not.
_EMAIL_DOMAIN = re.compile(
    r"(?:@|%40)[\w\u0300-\u036f-]{1,63}(?:\.[\w\u0300-\u036f-]{1,63}){0,8}"
    r"\.(?:xn--[A-Za-z0-9-]{1,59}|[^\W\d_]{2,24})"
)
_EMAIL_LOCAL_REVERSED = re.compile(r"[\w\u0300-\u036f.%+-]{1,64}")
_MAX_EMAIL_LOCAL = 64


def _redact_emails(text: str) -> str:
    """Find each ``@domain`` first and then read the name backwards from the ``@``: one pattern
    for the whole address would try (slowly) to start a name at every character of the text."""
    parts: list[str] = []
    done = 0
    for domain in _EMAIL_DOMAIN.finditer(text):
        at = domain.start()
        before = text[max(done, at - _MAX_EMAIL_LOCAL) : at]
        name = _EMAIL_LOCAL_REVERSED.match(before[::-1])
        if name is None:
            continue
        parts += [text[done : at - name.end()], "[REDACTED:email]"]
        done = domain.end()
    return "".join([*parts, text[done:]])


# Loosely written CPFs count only when their check digits are right.
_LOOSE_CPF = re.compile(r"(?<![0-9])[0-9]{3}[. ]?[0-9]{3}[. ]?[0-9]{3}[- ]?[0-9]{2}(?![0-9])")
_PLAIN_CNPJ = re.compile(r"(?<![0-9])[0-9]{14}(?![0-9])")
_CNPJ_WEIGHTS = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_WIDE_DIGITS = {0xFF10 + n: str(n) for n in range(10)}
_DASH_IN_NUMBER = re.compile(r"(?<=[0-9])[\u2010-\u2015\u2212\ufe63\uff0d](?=[0-9])")
_DOT_IN_NUMBER = re.compile(r"(?<=[0-9])\uff0e(?=[0-9])")


def _is_cpf(digits: str) -> bool:
    if len(set(digits)) == 1:
        return False
    for size in (9, 10):
        total = sum(int(d) * (size + 1 - i) for i, d in enumerate(digits[:size]))
        if total * 10 % 11 % 10 != int(digits[size]):
            return False
    return True


def _redact_loose_cpf(match: re.Match[str]) -> str:
    digits = re.sub("[^0-9]", "", match.group(0))
    return "[REDACTED:cpf]" if _is_cpf(digits) else match.group(0)


def _redact_plain_cnpj(match: re.Match[str]) -> str:
    digits = match.group(0)
    for size in (12, 13):
        weights = _CNPJ_WEIGHTS[-size:]
        rest = sum(int(d) * w for d, w in zip(digits, weights, strict=False)) % 11
        if int(digits[size]) != (0 if rest < 2 else 11 - rest):  # noqa: PLR2004 - CNPJ rule
            return digits
    return "[REDACTED:cnpj]"


def _plain_numbers(text: str) -> str:
    """Numbers written with full-width digits or typographic dashes, as the rules expect them."""
    if text.isascii():
        return text
    text = _DOT_IN_NUMBER.sub(".", text.translate(_WIDE_DIGITS))
    return _DASH_IN_NUMBER.sub("-", text)


def _apply(rules: list[tuple[re.Pattern[str], str]], text: str) -> str:
    for pattern, replacement in rules:
        text = pattern.sub(replacement, text)
    return text


def strip_controls(text: str) -> str:
    """Drop control (Cc) and invisible format (Cf) characters, keeping tabs and line feeds.

    PostgreSQL rejects NUL, escape sequences can forge terminal output, and invisible characters
    could split a secret so that no rule matches it. Carriage returns become line feeds.
    """
    text = _CONTROLS.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    if text.isascii():
        return text
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def redact(text: str) -> str:
    """Replace secrets and personal data in ``text`` with ``[REDACTED:<kind>]``.

    Control and invisible characters are stripped first (see ``strip_controls``).
    """
    text = _redact_emails(_apply(_RULES, _plain_numbers(strip_controls(text))))
    text = _PLAIN_CNPJ.sub(_redact_plain_cnpj, _LOOSE_CPF.sub(_redact_loose_cpf, text))
    return _apply(_PHONE_RULES, text)


def _bounded(text: str, limit: int) -> str:
    """Cap ``text`` before redaction so regex work stays bounded.

    When cut, the trailing partial token is dropped so a secret straddling the
    cut cannot leak a prefix. Unterminated private-key blocks are handled by
    the redaction rule itself (redacted to end of string).
    """
    cap = limit * _INPUT_MARGIN
    if len(text) <= cap:
        return text
    text = text[:cap]
    cut = max(text.rfind(c) for c in (" ", chr(9), chr(10), chr(13)))
    return text[:cut] if cut > 0 else text


def redact_capped(text: str, limit: int) -> str:
    """Redact ``text`` with bounded work, truncating the result to ``limit`` chars."""
    redacted = redact(_bounded(text, limit))
    if len(redacted) > limit or len(text) > limit * _INPUT_MARGIN:
        redacted = redacted[:limit] + _TRUNCATED_SUFFIX
    return redacted


def sanitize_finding(f: Finding) -> Finding:
    """Return a copy of ``f`` with text fields redacted and cleaned; ``target`` is left intact."""
    title = redact(_bounded(f.title, _MAX_TITLE_CHARS))[:_MAX_TITLE_CHARS]
    return f.model_copy(
        update={
            "title": title or _EMPTY_TITLE,  # a control-only title must stay a valid Finding
            "evidence": redact_capped(f.evidence, MAX_EVIDENCE_CHARS),
            "recommendation": redact_capped(f.recommendation, MAX_EVIDENCE_CHARS),
            "references": [strip_controls(r) for r in f.references],
            "item_key": None if f.item_key is None else strip_controls(f.item_key),
        }
    )
