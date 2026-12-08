"""A vcpkg.json manifest as it is declared (moved out of scanner.py, #702).

The ports it names, their floors ("version>=") as ranges, overrides as pinned
versions, the dependencies of its features. What vcpkg installed for a build
is :mod:`jochwacht_sbom.sbom.vcpkg_build`; :func:`scanner.scan_vcpkg_json`
hands these entries to it.
"""

from __future__ import annotations

import json
from pathlib import Path

from jochwacht_sbom.core.log import get_logger
from jochwacht_sbom.sbom.scanner import Dependency, _make_purl, _not_understood

logger = get_logger(__name__)

#: The version fields of a vcpkg override (one of them is set).
_VCPKG_VERSION_KEYS = ("version", "version-semver", "version-date", "version-string")


#: vcpkg features that build the tests (#497): their dependencies ship nothing
_VCPKG_TEST_FEATURES = frozenset({"test", "tests"})


def read_vcpkg_json(path: Path) -> list[Dependency]:
    """The ports a vcpkg.json manifest declares."""
    deps: list[Dependency] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _not_understood(path, exc)
        return deps

    if not isinstance(data, dict):
        # A JSON file whose top level is not an object is not this manifest:
        # measured on grpc (16.09.2026), examples/node/package.json holds a
        # STRING ("these examples have moved"). json.loads succeeds, and the
        # reader then crashed with AttributeError on data.get. Say it in the
        # same words as a parse failure, so it is visible, and carry on.
        _not_understood(path, f"top level is {type(data).__name__}, not an object")
        return deps

    # "overrides" pin a version for the whole graph and win over "version>="
    # (vcpkg's versioning rules); the port version is the port's own revision,
    # never part of the upstream version (#355: "1.0.1f#3" matched nothing).
    overrides: dict[str, tuple[str, str]] = {}
    raw_overrides = data.get("overrides", [])
    for entry in raw_overrides if isinstance(raw_overrides, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            continue
        version = next((str(entry[k]) for k in _VCPKG_VERSION_KEYS
                        if isinstance(entry.get(k), (str, int))), "")
        port = entry.get("port-version")
        if version:
            overrides[entry["name"]] = (version, str(port) if isinstance(port, int) else "")

    def component(name: str, minimum: str) -> Dependency:
        if name in overrides:
            version, port = overrides[name]
            return Dependency(
                name=name, version=version, ecosystem="vcpkg",
                purl=_make_purl("vcpkg", name, version),
                properties={"vcpkg-port-version": port} if port else {})
        # "version>=" is a floor, not the version that is built: the baseline
        # decides that, and without vcpkg's install it is unknown.
        return Dependency(name=name, version="", ecosystem="vcpkg",
                          purl=f"pkg:vcpkg/{name}",
                          declared_range=f">={minimum}" if minimum else "")

    def entries(raw: object) -> list[tuple[str, str]]:
        out = []
        for entry in raw if isinstance(raw, list) else []:
            if isinstance(entry, str):
                out.append((entry, ""))
            elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                out.append((entry["name"], str(entry.get("version>=", "") or "")))
        return out

    listed: set[str] = set()
    for name, minimum in entries(data.get("dependencies", [])):
        if name and name not in listed:
            listed.add(name)
            deps.append(component(name, minimum))
    # #497: the dependencies of a feature (vowpal_wabbit "tests": gtest,
    # "lda": boost-math) were not read. A feature on by default
    # (default-features) is built: its dependencies are required. Any other
    # is built only when asked for: optional, with the feature as the
    # condition. A direct dependency wins; a feature naming the port itself
    # (to switch on another of its features) is no dependency.
    own = data.get("name")
    raw_default = data.get("default-features", [])
    default = {f if isinstance(f, str) else f.get("name") for f in
               (raw_default if isinstance(raw_default, list) else [])
               if isinstance(f, (str, dict))}
    raw_features = data.get("features", {})
    features = raw_features if isinstance(raw_features, dict) else {}
    for feature in sorted(features, key=lambda f: (f not in default, f)):
        body = features[feature]
        for name, minimum in entries(body.get("dependencies") if isinstance(body, dict) else []):
            if not name or name in listed or name == own:
                continue
            listed.add(name)
            dep = component(name, minimum)
            dep.properties["vcpkg-feature"] = feature
            if feature.lower() in _VCPKG_TEST_FEATURES:
                # #497: a feature for the tests ships nothing
                dep.scope = "excluded"
                dep.scope_reason = (f"vcpkg.json feature {feature}: "
                                    "needed for tests only, not shipped")
            elif feature not in default:
                dep.scope = "optional"
                dep.condition = f"vcpkg.json: feature {feature}"
            deps.append(dep)
    # An override of a port that is no direct dependency pins it wherever the
    # graph pulls it in; whether it does is not proven without vcpkg itself.
    for name in sorted(set(overrides) - listed):
        dep = component(name, "")
        dep.scope = "optional"
        dep.properties["vcpkg-pinned-by"] = "overrides (not a direct dependency)"
        deps.append(dep)

    logger.info("Found %d dependencies in %s", len(deps), path)
    return deps
