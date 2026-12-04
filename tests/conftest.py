"""Shared fixtures — every test starts with an empty diagnosis record."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from jochwacht_sbom import diagnosis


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
