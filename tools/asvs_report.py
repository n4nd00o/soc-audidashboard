"""OWASP ASVS 4.0.3 level 2 checklist: validate ``security/asvs.toml`` and render the page.

    uv run python tools/asvs_report.py            # write docs/security/asvs.md

Each requirement is ``id = [status, topic, evidence, note]``. Evidence is a ``;`` list of
``path`` or ``path::text``; both the file and the text must exist, so a renamed test or a deleted
control breaks CI instead of leaving a stale claim. Everything but ``ok`` needs a note.
"""

from __future__ import annotations

import re
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "security" / "asvs.toml"
LEVEL2 = ROOT / "security" / "asvs-4.0.3-level2.txt"
PAGE = ROOT / "docs" / "security" / "asvs.md"
STATUS = {"ok": "Atende", "partial": "Parcial", "gap": "Falta", "na": "Não se aplica"}
CHAPTERS = {
    "1": "Arquitetura e modelagem de ameaças", "2": "Autenticação", "3": "Sessão",
    "4": "Controle de acesso", "5": "Validação, sanitização e codificação",
    "6": "Criptografia em repouso", "7": "Erros e logs", "8": "Proteção de dados",
    "9": "Comunicação", "10": "Código malicioso", "11": "Lógica de negócio",
    "12": "Arquivos e recursos", "13": "API", "14": "Configuração",
}  # fmt: skip


class Item(NamedTuple):
    status: str
    topic: str
    evidence: str
    note: str


def level2_ids() -> list[str]:
    lines = LEVEL2.read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line and not line.startswith("#")]


def load() -> dict[str, Item]:
    data = tomllib.loads(DATA.read_text(encoding="utf-8"))
    short = data.pop("aliases")
    items = {}
    for key, (status, topic, evidence, note) in data["items"].items():
        parts = [part.strip() for part in evidence.split(";")]
        for name, path in short.items():
            parts = [re.sub(f"^{re.escape(name)}/", f"{path}/", part) for part in parts]
        items[key] = Item(status, topic, "; ".join(parts), note)
    return items


def sources(item: Item) -> list[tuple[str, str]]:
    parts = [part.strip() for part in item.evidence.split(";") if part.strip()]
    return [(path, text) for path, _, text in (part.partition("::") for part in parts)]


def _cites(file: Path, text: str) -> bool:
    """`text` as a whole word, so a test renamed with a suffix no longer counts."""
    pattern = rf"(?<!\w){re.escape(text)}" if text[0].isalnum() else re.escape(text)
    pattern += r"(?!\w)" if text[-1].isalnum() else ""
    return re.search(pattern, file.read_text(encoding="utf-8")) is not None


def _item_problems(key: str, item: Item, root: Path) -> list[str]:
    if item.status not in STATUS:
        return [f"{key}: unknown status {item.status!r}"]
    if item.status == "ok" and not item.evidence.strip():
        return [f"{key}: needs evidence"]
    if item.status != "ok" and not item.note.strip():
        return [f"{key}: needs a note"]
    if "\n" in "".join(item):
        return [f"{key}: every field must be one line"]
    found = []
    for path, text in sources(item):
        file = (root / path).resolve()
        if not file.is_relative_to(root.resolve()) or not file.is_file():
            found.append(f"{key}: missing file {path}")
        elif text and not _cites(file, text):
            found.append(f"{key}: {text!r} not found in {path}")
    return found


def problems(items: dict[str, Item], expected: list[str], root: Path) -> list[str]:
    found = [f"{key}: not answered" for key in expected if key not in items]
    found += [f"{key}: not a level 2 requirement" for key in items if key not in expected]
    for key, item in items.items():
        if key in expected:
            found += _item_problems(key, item, root)
    return found


def _row(key: str, item: Item) -> str:
    links = []
    for path, text in sources(item):
        name = path.rsplit("/", 1)[-1]
        links.append(f"[{name}](../../{path})" + (f" `{text}`" if text else ""))
    cells = [f"V{key}", item.topic, STATUS[item.status], "<br>".join(links) or "—", item.note]
    return "| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |"


def render(items: dict[str, Item]) -> str:
    count = Counter(item.status for item in items.values())
    lines = [
        "# OWASP ASVS 4.0.3, nível 2",
        "",
        "> Gerado por `tools/asvs_report.py` a partir de `security/asvs.toml`: não edite à mão.",
        "> *EN: self-assessment against every level 2 requirement, with evidence checked by CI. It",
        "> is not a third-party audit or a certification.*",
        "",
        "É uma **autoavaliação**, não uma auditoria de terceiros nem uma certificação. Os tópicos",
        "são resumos nossos; o texto oficial está em <https://github.com/OWASP/ASVS/tree/v4.0.3>.",
        "O CI confere que todos os requisitos foram respondidos e que cada arquivo e teste citado",
        "existe.",
        "",
        "| " + " | ".join(STATUS.values()) + " | Total |",
        "|" + "---|" * (len(STATUS) + 1),
        "| " + " | ".join(str(count[s]) for s in STATUS) + f" | {len(items)} |",
        "",
        "## O que falta",
        "",
    ]
    lines += [f"- **V{k}** {i.topic}: {i.note}" for k, i in items.items() if i.status == "gap"]
    for chapter, title in CHAPTERS.items():
        lines += [
            "",
            f"## V{chapter}. {title}",
            "",
            "| Item | Tópico | Situação | Evidência | Nota |",
        ]
        lines.append("|---|---|---|---|---|")
        lines += [_row(k, i) for k, i in items.items() if k.split(".")[0] == chapter]
    return "\n".join(lines) + "\n"


def main() -> int:
    items = load()
    found = problems(items, level2_ids(), ROOT)
    for problem in found:
        print(f"asvs: {problem}", file=sys.stderr)
    if not found:
        PAGE.write_bytes(render(items).encode("utf-8"))
        print(f"asvs: {len(items)} requirements, {dict(Counter(i.status for i in items.values()))}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
