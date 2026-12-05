"""Shared fixtures — every test starts with an empty diagnosis record."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from jochwacht_sbom import diagnosis

if TYPE_CHECKING:
    from collections.abc import Sequence


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--story", default="",
        help="run only the story tests of this ticket number, or 'all' "
             "(the small run of the coordination's tickets, STORY=<nr>)")


def pytest_collection_modifyitems(config: pytest.Config,
                                  items: Sequence[pytest.Item]) -> None:
    """A story test (marker ``story(n)``) runs only with ``--story n`` or
    ``--story all``; with ``--story`` set, nothing else runs. Story tests
    use real projects and may need the story workflow's preparation."""
    wanted = str(config.getoption("--story")).strip()
    keep: list[pytest.Item] = []
    drop: list[pytest.Item] = []
    for item in items:
        marks = [str(a) for m in item.iter_markers("story") for a in m.args]
        hit = (bool(marks) and wanted in ("all", *marks)) if wanted else not marks
        (keep if hit else drop).append(item)
    if drop:
        config.hook.pytest_deselected(items=drop)
        items[:] = keep  # type: ignore[index]


@pytest.fixture(autouse=True)
def _fresh_diagnosis() -> Iterator[None]:
    diagnosis.reset()
    yield
    diagnosis.reset()


@pytest.fixture(autouse=True)
def _release_label(monkeypatch: pytest.MonkeyPatch) -> None:
    """--send needs the product, a release label and its kind (contract v1,
    X-Product, X-Version, X-Version-Kind). Tests that send name them through
    the environment; the tests of a missing one remove it. It also keeps the
    values of the developer's own shell (or a CI step) out of the tests."""
    monkeypatch.setenv("JOCHWACHT_RELEASE", "test-1.0")
    monkeypatch.setenv("JOCHWACHT_PRODUCT", "fw")
    monkeypatch.setenv("JOCHWACHT_VERSION_KIND", "tag")
    for name in ("JOCHWACHT_VERSION", "JOCHWACHT_COMMIT", "JOCHWACHT_PURPOSE",
                 "JOCHWACHT_API_URL"):
        monkeypatch.delenv(name, raising=False)
