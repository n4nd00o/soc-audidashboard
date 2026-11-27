"""Read-only code viewer with a small keyword/string/comment highlighter."""

import re

from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat, QTextDocument
from PySide6.QtWidgets import QPlainTextEdit, QWidget

from audidash_desktop.theme import ThemeTokens

_KEYWORDS: dict[str, tuple[str, ...]] = {
    "python": tuple(
        [
            "and",
            "as",
            "assert",
            "async",
            "await",
            "break",
            "class",
            "continue",
            "def",
            "del",
            "elif",
            "else",
            "except",
            "finally",
            "for",
            "from",
            "global",
            "if",
            "import",
            "in",
            "is",
            "lambda",
            "None",
            "nonlocal",
            "not",
            "or",
            "pass",
            "raise",
            "return",
            "try",
            "while",
            "with",
            "yield",
            "True",
            "False",
        ]
    ),
    "bash": tuple(
        [
            "if",
            "then",
            "else",
            "elif",
            "fi",
            "for",
            "while",
            "until",
            "do",
            "done",
            "case",
            "esac",
            "function",
            "in",
            "return",
            "exit",
            "export",
            "local",
            "readonly",
            "set",
            "unset",
        ]
    ),
    "powershell": tuple(
        [
            "if",
            "else",
            "elseif",
            "switch",
            "foreach",
            "for",
            "while",
            "do",
            "until",
            "function",
            "param",
            "begin",
            "process",
            "end",
            "return",
            "break",
            "continue",
            "try",
            "catch",
            "finally",
            "throw",
            "trap",
        ]
    ),
}
_STRING = r"\"[^\"\n]*\"|'[^'\n]*'"
_COMMENT = r"#[^\n]*"


def _fmt(color: str, *, bold: bool = False) -> QTextCharFormat:
    fmt = QTextCharFormat()
    fmt.setForeground(QColor(color))
    if bold:
        fmt.setFontWeight(QFont.Weight.Bold)
    return fmt


class SourceHighlighter(QSyntaxHighlighter):
    """Highlights keywords, strings and comments; later rules win over earlier ones."""

    def __init__(self, document: QTextDocument, language: str, tokens: ThemeTokens) -> None:
        super().__init__(document)
        words = _KEYWORDS.get(language, ())
        flags = re.IGNORECASE if language == "powershell" else re.NOFLAG
        self._rules: list[tuple[re.Pattern[str], QTextCharFormat]] = []
        if words:
            pattern = re.compile(r"\b(?:" + "|".join(words) + r")\b", flags)
            self._rules.append((pattern, _fmt(tokens.accent, bold=True)))
        self._rules.append((re.compile(_STRING), _fmt(tokens.band_low)))
        self._rules.append((re.compile(_COMMENT), _fmt(tokens.muted)))

    def highlightBlock(self, text: str) -> None:  # noqa: N802 (Qt override)
        for pattern, fmt in self._rules:
            for match in pattern.finditer(text):
                self.setFormat(match.start(), match.end() - match.start(), fmt)


class CodeView(QPlainTextEdit):
    """Read-only monospaced view; shows only text it is given (already escaped)."""

    def __init__(self, language: str, tokens: ThemeTokens, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setReadOnly(True)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        font = QFont("Consolas")
        font.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(font)
        self.setAccessibleName("Código-fonte do plugin")
        self._highlighter = SourceHighlighter(self.document(), language, tokens)

    def set_language(self, language: str, tokens: ThemeTokens) -> None:
        self._highlighter.setDocument(None)
        self._highlighter = SourceHighlighter(self.document(), language, tokens)
