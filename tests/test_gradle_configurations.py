"""#508: which Gradle configurations ship."""

from __future__ import annotations

from pathlib import Path

import pytest

from jochwacht_sbom.sbom.scanner import _gradle_ships, scan_gradle_lockfile


@pytest.mark.parametrize("conf", ["compileClasspath", "runtimeClasspath",
                                  "releaseRuntimeClasspath", "jvmCompileClasspath"])
def test_ships(conf: str) -> None:
    assert _gradle_ships(conf)


@pytest.mark.parametrize("conf", ["testRuntimeClasspath", "androidTestCompileClasspath",
                                  "testFixturesRuntimeClasspath", "annotationProcessor",
                                  "errorprone", "ratDeps", "jarValidation", "classpath",
                                  "kapt", "myruntimeClasspathX"])
def test_does_not_ship(conf: str) -> None:
    assert not _gradle_ships(conf)


def test_lockfile(tmp_path: Path) -> None:
    f = tmp_path / "gradle.lockfile"
    f.write_text("# Gradle\n"
                 "a:shipped:1=compileClasspath,testRuntimeClasspath\n"
                 "a:tested:2=testCompileClasspath,testRuntimeClasspath\n"
                 "a:bare:3\n"
                 "empty=annotationProcessor\n", encoding="utf-8")
    d = {x.name: (x.scope, x.scope_reason) for x in scan_gradle_lockfile(f)}
    assert d == {
        "a/shipped": ("", ""),
        "a/tested": ("excluded", "gradle.lockfile: only in testCompileClasspath, "
                                 "testRuntimeClasspath; not shipped"),
        "a/bare": ("", ""),          # no configuration named: nothing to judge by
    }
