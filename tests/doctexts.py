"""Every text a reader of this repository gets: README.md and docs/.

For a test that checks a sentence is said nowhere. A test that checks a
sentence is there reads the one file of docs/ that holds it.
"""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def every_text() -> str:
    """README.md and every docs/**/*.md, whitespace collapsed."""
    pages = sorted((_ROOT / "docs").rglob("*.md"))
    assert len(pages) > 10, pages  # the walk itself works
    return " ".join(word for page in (_ROOT / "README.md", *pages)
                    for word in page.read_text(encoding="utf-8").split())
