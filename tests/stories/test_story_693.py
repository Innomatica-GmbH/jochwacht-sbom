"""#693: the NuGet packages of a .NET project, with the version MSBuild gives.

Measured 08.12.2026 (jochwacht-sbom 0.23.0, one real repository per form):
packages.lock.json (siemens/opc-ua-pubsub-dotnet, 52 of 52), packages.config
(OpenLiveWriter, 22 of 22; nanoFramework.IoT.Device, 147 of 147) were
complete. Central versions with imports were not: Polly gave 30 of its 41
packages. Its test projects take xunit, Shouldly and the analyzers from
eng/Test.targets, which Directory.Build.targets imports as
eng/$(ProjectType).targets; the project file alone does not name them.

The real MSBuild files of Polly 4384160 and dotnet/iot e8765f2.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from storykit import FIX, props


def _nuget(b: Any) -> dict[tuple[str, str], dict[str, Any]]:
    return {(c["name"], c.get("version") or ""): c for c in b.of("pkg:nuget/")}


@pytest.mark.story(693)
def test_polly_packages_from_imported_targets_with_central_versions(
        tmp_path: Path, bill: Any) -> None:
    proj = tmp_path / "Polly"
    shutil.copytree(FIX / "polly_4384160", proj)
    comps = _nuget(bill(proj))
    # from eng/Test.targets (imported as eng/$(ProjectType).targets), the
    # version from Directory.Packages.props
    shouldly = comps[("Shouldly", "4.3.0")]
    assert props(shouldly)["jochwacht:msbuild-file"] == "eng/Test.targets"
    assert shouldly["purl"] == "pkg:nuget/Shouldly@4.3.0"
    assert ("xunit.v3.mtp-v2", "4.0.3") in comps
    # from eng/Analyzers.targets, imported by eng/Common.targets
    assert ("SonarAnalyzer.CSharp", "10.37.0.15768") in comps
    # every package with a version
    assert all(v for _, v in comps), sorted(n for n, v in comps if not v)


@pytest.mark.story(693)
def test_polly_version_by_target_framework_is_each_candidate(
        tmp_path: Path, bill: Any) -> None:
    """Directory.Packages.props sets Microsoft.Bcl.TimeProvider per target
    framework; the test project overrides it for .NET Framework. Which one
    a build takes depends on the framework: each is in the bill, optional,
    with its condition - none is picked."""
    proj = tmp_path / "Polly"
    shutil.copytree(FIX / "polly_4384160", proj)
    comps = _nuget(bill(proj))
    found = {v for n, v in comps if n == "Microsoft.Bcl.TimeProvider"}
    assert found == {"8.0.0", "8.0.1", "9.0.0", "10.0.0", "11.0.0"}
    for v in found:
        c = comps[("Microsoft.Bcl.TimeProvider", v)]
        assert c["scope"] == "optional"
        assert "TargetFramework" in props(c)["jochwacht:condition"]


@pytest.mark.story(693)
def test_iot_property_set_by_the_sdk_stays_open(tmp_path: Path, bill: Any) -> None:
    """The counter-check: dotnet/iot imports eng/ through a property the
    Arcade SDK sets outside the repository. Not followed, not guessed: the
    version stays open with the reason, the import is named."""
    proj = tmp_path / "iot"
    shutil.copytree(FIX / "iot_e8765f2", proj)
    b = bill(proj)
    ports = _nuget(b)[("System.IO.Ports", "")]
    assert ports["purl"] == "pkg:nuget/System.IO.Ports"
    assert props(ports)["jochwacht:declared-range"] == "$(SystemIOPortsPackageVersion)"
    assert "not guessed" in props(ports)["jochwacht:not-resolved-reason"]
    assert "$(RepositoryEngineeringDir)Versions.external.props not followed" in b.output
