"""The collector's component and statistics models.

``CheckComponent`` and ``CheckStats`` carry what the readers found from the
collector to the bill (``sbom_out``): the local CycloneDX file and, on
``--send``, the same bill as upload. The former check payload for
``POST /api/v1/check/submit`` is gone: no service receives it
(coordination 05.12.2026).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CheckComponent(BaseModel):
    """One detected third-party component (metadata only).

    ``supplier``/``license``/``purl``/``cpe`` are filled ONLY for
    components declared by the customer in ``jochwacht-deps.yaml``
    (``source_type == "declared"``) — never for discovered ones.
    """

    name: str
    version: str = ""
    ecosystem: str = ""
    source_type: str = ""  # e.g. "lockfile", "declared", "regex-cmake"
    tier: int = 0
    confidence: float = 1.0
    supplier: str = ""
    license: str = ""
    purl: str = ""
    cpe: str = ""
    #: The purl the reader found (``purl`` above is the customer's own
    #: declaration). The bill writes it, the local file and the upload of
    #: ``--send`` alike: the service matches by purl (#294).
    local_purl: str = Field(default="", exclude=True)
    #: What the source declared instead of a version (``branch:main`` for a
    #: west project on a branch, a range for a NuGet floor). Local bill only.
    declared_range: str = Field(default="", exclude=True)
    #: Further facts of the reader (``vcpkg-port-version`` …), written as
    #: ``jochwacht:<key>`` properties of the component. Local bill and upload.
    properties: dict[str, str] = Field(default_factory=dict, exclude=True)
    #: CycloneDX scope — "excluded" marks test/example material and dev
    #: tooling: listed, but never gating.
    scope: str = ""
    #: Why a resolution is not shipped (a PEP 508 marker that is false for
    #: every declared target environment) and the markers themselves.
    #:
    #: ``exclude=True`` on purpose: these never leave the machine. The
    #: promise of this tool is that only names and versions travel, and the
    #: preview before ``--send`` shows exactly that. The information is for
    #: the LOCAL bill, where it tells the customer why a component of their
    #: own lockfile is marked as not shipped. The payload carries the
    #: consequence (``scope="excluded"``), which is what stops a finding
    #: from being counted as shipped — the reason is not needed for that.
    scope_reason: str = Field(default="", exclude=True)
    markers: tuple[str, ...] = Field(default_factory=tuple, exclude=True)
    marker_note: str = Field(default="", exclude=True)
    #: A CMake find_package behind an off-by-default option is an ALTERNATIVE,
    #: not a component of the default build (Befund 38/44). When set, this
    #: carries the plain-text guard ("nur bei: PAHO_WITH_LIBRESSL"): the
    #: component travels MARKED so the report can say "your project can be
    #: built with OpenSSL or LibreSSL — configure once", but it is never
    #: counted as a present component and never gates the traffic light.
    condition: str = ""
    #: #523: each condition its own jochwacht:condition in the LOCAL bill;
    #: the upload carries ``condition``, their plain-text join.
    conditions: list[str] = Field(default_factory=list, exclude=True)

    #: What a build directory proves (0.20, coordination 13.11.2026). LOCAL bill
    #: only, all excluded from the payload: the upload stays names, versions and
    #: own declarations unless the customer chooses otherwise. The records are
    #: the shared core's (sbom/build_files.FileRecord, Creator).
    local_license: str = Field(default="", exclude=True)
    local_license_origin: str = Field(default="", exclude=True)
    #: The build's own words that no tier of TR-03183-2 §6.1 resolves (Yocto):
    #: written as license.name, never as an identifier.
    local_license_is_text: bool = Field(default=False, exclude=True)
    #: The components Buildroot names in parentheses ("GPL-2.0-or-later
    #: (programs); LGPL-2.1-or-later (libraries)"), written as a property.
    local_license_scope: str = Field(default="", exclude=True)
    #: Buildroot names several parts (sicherheit-2 BR2): which part a delivered
    #: file falls under is not stated, so no licence is claimed for the file.
    local_license_by_part: bool = Field(default=False, exclude=True)
    local_cpe: str = Field(default="", exclude=True)
    #: Checksums a lockfile states (#319), CycloneDX algorithm → hex.
    local_hashes: dict[str, str] = Field(default_factory=dict, exclude=True)
    #: Checksums stated per file only (several wheels, no sdist). Local only.
    local_file_hashes: int = Field(default=0, exclude=True)
    #: #510: they name no file (requirements --hash, Pipfile.lock). Local only.
    local_file_hashes_unnamed: bool = Field(default=False, exclude=True)
    patches: list[dict[str, Any]] = Field(default_factory=list, exclude=True)
    delivered_files: list[Any] = Field(default_factory=list, exclude=True)
    delivered_image: Any = Field(default=None, exclude=True)
    not_evidenced: str = Field(default="", exclude=True)
    creator_url: str = Field(default="", exclude=True)
    creator_origin: str = Field(default="", exclude=True)
    creator_gap: str = Field(default="", exclude=True)


class CheckStats(BaseModel):
    """Aggregate statistics about the scan (no paths, counts only)."""

    build_files_scanned: int = 0
    ecosystems: list[str] = Field(default_factory=list)
    #: Human-readable build-output sources (file NAMES only, never paths).
    build_output_sources: list[str] = Field(default_factory=list)
    #: Names not counted as components because they are the project itself
    #: (exact, in the ecosystem of the declaring file). Local only: shown to
    #: the customer, never sent.
    own_project_entries: list[str] = Field(default_factory=list, exclude=True)
    #: File NAMES skipped for their size (over core.file_limit),
    #: each once. Local only: shown to the customer, never sent.
    oversized_files: list[str] = Field(default_factory=list, exclude=True)
    #: NAMES of files and folders the user may not read (#327), each once.
    #: Local only: shown to the customer, never sent.
    unreadable_files: list[str] = Field(default_factory=list, exclude=True)
    #: Files a reader could not understand (#300), relative to the scanned
    #: folder, with the reason: the bill lacks what they hold. Local only.
    not_understood_files: list[str] = Field(default_factory=list, exclude=True)
    #: Every pip requirements file read, relative, with its own number of
    #: requirements and its role (#300, coordination 04.12.2026). Local only.
    requirements_read: list[str] = Field(default_factory=list, exclude=True)
    #: #542: "platformio.ini: <pattern>" of extra_configs without a file
    pio_extra_missing: list[str] = Field(default_factory=list, exclude=True)
    #: #491: "yarn.lock (why)" whose development packages are not told apart
    lock_unscoped: list[str] = Field(default_factory=list, exclude=True)
    #: #606: the repositories of the product, metadata.component.components
    repo_parts: list[dict[str, object]] = Field(default_factory=list, exclude=True)
    #: Requirement lines pip refuses (#301: ``requests==``), as
    #: ``file: line``; their component carries no version. Local only.
    requirements_incomplete: list[str] = Field(default_factory=list, exclude=True)
    #: Maven components a pom.xml lists without a version (dependencyManagement).
    version_managed: list[str] = Field(default_factory=list, exclude=True)
    #: #509: parent poms not read, "g:a:v (reason)"
    pom_parents_unread: list[str] = Field(default_factory=list, exclude=True)
    #: Links in the scanned folder that lead out of it, not followed (#327).
    #: Relative paths inside the customer's own folder; local only, never sent.
    links_outside: list[str] = Field(default_factory=list, exclude=True)
    #: #711: folders deeper than tree.MAX_DEPTH, relative, not read: the bill
    #: is incomplete (named in the closing line and in the bill). Local only.
    too_deep: list[str] = Field(default_factory=list, exclude=True)
    #: npm (#318): packages listed under their real name instead of the
    #: alias folder, and packages kept as shipped although a copy elsewhere
    #: is dev/test material. Local only.
    npm_aliases: int = Field(default=0, exclude=True)
    #: The project's own name, version and licence from its root
    #: package.json (#319), for metadata.component of the local bill.
    root_identity: list[str] = Field(default_factory=list, exclude=True)
    scope_raised: int = Field(default=0, exclude=True)
    #: In-tree Buildroot source folders (relative, "." = the scanned folder)
    #: the generic scanners did not read: Buildroot's own tooling is not the
    #: product, its build says what is. Local only: shown, never sent.
    buildroot_source_skipped: list[str] = Field(default_factory=list, exclude=True)
    #: F26: builds whose package list lacks the kernel or the C library, as said
    build_incomplete: list[str] = Field(default_factory=list, exclude=True)
    #: What the build readers could not prove (duplicate rootfs paths, a
    #: rootfs over the reading limit, hard links, files without a package,
    #: unreadable feeds). Local only: shown, never sent (sicherheit-2 SY1).
    build_warnings: list[str] = Field(default_factory=list, exclude=True)
    #: A Yocto build was found whose image's packages are unknown (manifest
    #: missing or testdata.json unusable): the empty-bill text names that.
    yocto_scope_unknown: bool = Field(default=False, exclude=True)
    #: (name, version) of the product when exactly one build directory was
    #: read and names it (Buildroot's metadata.component, Yocto's image
    #: recipe): the local bill's metadata.component, as the suite writes it.
    #: Local only: the upload keeps its header (suite-d's parity finding).
    build_product: list[str] = Field(default_factory=list, exclude=True)
    #: "buildroot" or "yocto" for build_product, and the build tool's own
    #: version where it is known (Buildroot's, from .config): together they
    #: tell a product version the customer chose from a tool default.
    build_product_kind: str = Field(default="", exclude=True)
    build_tool_version: str = Field(default="", exclude=True)
    #: Number of conditional ALTERNATIVES carried in the payload —
    #: not part of the component count, surfaced so the report can prompt the
    #: customer to pick a backend / configure the build.
    conditional: int = 0
    #: CycloneDX lifecycle phase of what was read (Befund 52 — the collector
    #: must carry the same statement as the suite): "build" when a configured
    #: build (CMakeCache.txt) or resolved output (lockfile/build output) was
    #: read, "design" when only declarations were, "" when nothing was found.
    lifecycle: str = ""
    #: True when a Go dependency set came from go.sum (ALL versions, incl.
    #: superseded) instead of the linked set (``go list -deps``) — no Go
    #: toolchain / no buildable package on the customer's machine. The server
    #: records the note so a go.sum-only bill is not read as the built set
    go_versions_unresolved: bool = False
    #: Why go list gave no linked set (local output only, never uploaded).
    go_notes: list[str] = Field(default_factory=list, exclude=True)
    #: A Go module was read without toolchain and without vendor/: its part of
    #: the bill is go.mod's requirements, not the built set (#368). Local only.
    go_tool_missing: bool = Field(default=False, exclude=True)
    #: #498: the Go version go.mod asks for when the installed one is older
    #: ("" = not the reason); then the closing note says "too old", not "missing"
    go_needed: str = Field(default="", exclude=True)
    #: A composer.json was read without composer.lock (#372). Local only.
    composer_lock_missing: bool = Field(default=False, exclude=True)
    #: Read files that state checksums this collector does not take over
    #: (0.22.0-a): the output must not say the project states none. Local only.
    checksums_not_read: list[str] = Field(default_factory=list, exclude=True)
