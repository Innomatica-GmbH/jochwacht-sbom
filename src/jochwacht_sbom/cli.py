"""CLI entry point for jochwacht-sbom (standalone CRA Readiness Check collector).

Usage:
    jochwacht-sbom .                          # read the build, write your SBOM — sends NOTHING
    jochwacht-sbom . --send                   # …and send it to your subscription
                                              #   (key in JOCHWACHT_API_KEY)
    jochwacht-sbom status [--wait 600]        # the light of the version you sent
    jochwacht-sbom . --sbom bill.json         # write the SBOM somewhere else
    jochwacht-sbom . --dry-run                # show exactly what a send would contain
    jochwacht-sbom . --output payload.json    # offline / firewall fallback

Exit codes: 0 = success, 1 = error (including a defect in a reader — the
bill is incomplete, a local diagnosis file is written), 2 = no supported
build system found, 3 = sent and accepted, but Jochwacht could not read the
SBOM in (ingest_failed, with its reason). ``status``: 0 = the light (with
purpose build it never refuses), 1 = purpose release and the version must not
be released, 2 = an error, a later upload replaced this one, or still read in
or compared when --wait is over, 3 = ingest_failed.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

import click

from jochwacht_sbom import __version__, api, diagnosis, embedded, env, filenames
from jochwacht_sbom.collector import collect_components
from jochwacht_sbom.core.exceptions import JochwachtError
from jochwacht_sbom.core.log import SafeConsole, fg
from jochwacht_sbom.sbom_out import (
    SPEC_VERSION,
    SPEC_VERSIONS,
    UPLOAD_PRODUCT_FALLBACK,
    classify_existing,
    upload_bytes,
    write_cyclonedx,
)

if TYPE_CHECKING:
    from jochwacht_sbom.payload import CheckComponent

_PRIVACY_URL = "https://jochwacht.dev/check-privacy"

console = SafeConsole(stderr=True)
_stdout = SafeConsole(soft_wrap=True)


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="jochwacht-sbom")
@click.argument(
    "path",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".",
)
@click.option(
    "--send",
    is_flag=True,
    help="Send the SBOM written here to your Jochwacht subscription "
    "(POST /v1/sbom-uploads). The key comes from JOCHWACHT_API_KEY (never from "
    "the command line), the address from JOCHWACHT_API_URL (default "
    "https://api.jochwacht.dev); https only, no redirect is followed. Needs "
    "--product, the release and its kind. The answer is kept in "
    ".jochwacht/last-upload.json for `jochwacht-sbom status` — a later CI step "
    "must run in the same directory, or pass --status-href. Without this flag "
    "NOTHING is transmitted.",
)
@click.option(
    "--product",
    default=lambda: os.environ.get(api.PRODUCT_ENV, ""),
    show_default="JOCHWACHT_PRODUCT",
    help="The product the SBOM belongs to: its id prd_… or its name as in the "
    "portal; needed for --send. The product must exist in the portal: the upload "
    "never creates one.",
)
@click.option(
    "--release",
    default=lambda: os.environ.get(api.RELEASE_ENV, "") or os.environ.get(api.VERSION_ENV, ""),
    show_default="JOCHWACHT_RELEASE or JOCHWACHT_VERSION",
    help="The release of the product version you send (for example 1.4.2), at most "
    "100 characters. A new label is a new release with a full check, the same label "
    "replaces its previous version. In CI name it here (for example your tag). "
    "Without it the label comes from the git tag on the current commit or the "
    "product version a build states, else nothing is sent; that derivation is meant "
    "for work on your own machine, because it comes from the scanned content.",
)
@click.option(
    "--version-kind",
    "version_kind",
    default=lambda: os.environ.get(api.KIND_ENV, ""),
    show_default="JOCHWACHT_VERSION_KIND",
    help="branch (the version is replaced by every upload, e.g. main) or tag (a "
    "release, pinned). Needed for --send; never guessed. Only a label taken from "
    "the git tag on the current commit is a tag without it.",
)
@click.option(
    "--commit",
    default=lambda: os.environ.get(api.COMMIT_ENV, ""),
    show_default="JOCHWACHT_COMMIT",
    help="The commit the SBOM was built from (sent as X-Commit). Without it the "
    "commit of the scanned folder's .git, when there is one.",
)
@click.option(
    "--no-send",
    "never_send",
    is_flag=True,
    help="Never ask and never transmit: just read the build and write the "
    "SBOM. For anyone who has decided they will not send.",
)
@click.option(
    "--yes",
    "assume_yes",
    is_flag=True,
    help="Skip the confirmation question (for scripts/CI). Only meaningful "
    "together with --send.",
)
@click.option(
    "--ingest-wait",
    type=click.IntRange(min=0),
    default=300,
    show_default=True,
    help="With --send: seconds to wait while Jochwacht reads the accepted SBOM in, "
    "then the result (added, removed). Longer: jochwacht-sbom status --wait.",
)
@click.option(
    "--sbom",
    "sbom_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Where to write the CycloneDX SBOM (default: ./sbom.cdx.json). An SBOM "
    "this tool wrote there before is replaced, and the run says so; any other "
    "file is left untouched (exit 1).",
)
@click.option("--code", default="", hidden=True,
              help="Gone with the free report (ends with a message).")
@click.option("--voucher", default="", hidden=True,
              help="Gone with the free report (ends with a message).")
@click.option(
    "--cyclonedx",
    "spec_version",
    type=click.Choice(list(SPEC_VERSIONS)),
    default=SPEC_VERSION,
    show_default=True,
    help="CycloneDX version of the bill written locally. 1.7 is the current "
         "specification (released 2025-10, ECMA-424 2nd edition); 1.6 is the "
         "minimum BSI TR-03183-2 v2.1.0 accepts and what most tooling reads.",
)
@click.option(
    "--lang", type=click.Choice(["de", "en"]), default=None, hidden=True,
    help="Gone with the free report (changes nothing).",
)
@click.option("--email", "contact_email", default="", hidden=True,
              help="Gone with the free report (ends with a message).")
@click.option(
    "--dry-run",
    is_flag=True,
    help="Print the SBOM exactly as --send would upload it (the same bytes as "
    ".jochwacht/sent.cdx.json; serialNumber and timestamp are new on every run), "
    "upload nothing.",
)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write the SBOM that --send would upload to a file, upload nothing "
    "(for the portal's upload form or your own curl).",
)
@click.option(
    "--anonymize",
    is_flag=True,
    hidden=True,
    help="Gone with the free report: the upload never names the scanned folder.",
)
@click.option(
    "--with-tools",
    is_flag=True,
    help="Additionally use native package-manager CLIs (cargo, go, npm, cmake, gradle, ...) "
         "if installed. This runs the project's own build code (CMakeLists.txt, gradlew, "
         "conanfile.py, Maven plugins), and these tools may download from the network: "
         "only on code you trust, never on a pull request from a fork.",
)
@click.option(
    "--no-declared-metadata",
    "no_declared_metadata",
    is_flag=True,
    help="Do not transmit supplier/license/purl/cpe you declared in "
    "jochwacht-deps.yaml (they are included by default because you wrote "
    "them for SBOM purposes; --dry-run shows the payload either way).",
)
@click.option(
    "--target-env",
    "target_env",
    default="",
    metavar="SPEC",
    help='The environments your product ships into, e.g. '
    '"python=3.10;platform=linux;arch=aarch64,x86_64". A Python lockfile '
    "resolution whose PEP 508 markers are false for all of them is marked "
    "as not shipped instead of being reported as a component you ship. "
    "Without this nothing is evaluated. Keys: python, platform, arch, "
    "system, os, implementation.",
)
@click.option("--url", default="", hidden=True,
              help="Gone with the free report; the address is JOCHWACHT_API_URL.")
def main(  # noqa: PLR0913 — CLI surface, mirrors documented flags
    path: Path,
    send: bool,
    product: str,
    release: str,
    version_kind: str,
    commit: str,
    never_send: bool,
    assume_yes: bool,
    ingest_wait: int,
    sbom_path: Path | None,
    code: str,
    voucher: str,
    spec_version: str,
    lang: str | None,
    target_env: str,
    contact_email: str,
    dry_run: bool,
    output: Path | None,
    anonymize: bool,
    with_tools: bool,
    no_declared_metadata: bool,
    url: str,
) -> None:
    """Read your build and write your bill of materials — locally.

    Scans PATH (default: current directory) for lockfiles and build files —
    including CONFIGURED builds (CMakeCache.txt), Yocto/Buildroot build
    output and unpacked Debian or Alpine images (the installed packages of
    var/lib/dpkg/status resp. lib/apk/db/installed) — and writes a
    CycloneDX SBOM next to you. The default run
    TRANSMITS NOTHING.

    --send sends that SBOM to your subscription; `jochwacht-sbom status`
    then reads the light of its version.
    """
    try:
        _run(
            path=path,
            send=send,
            product=product,
            release=release,
            version_kind=version_kind,
            commit=commit,
            never_send=never_send,
            assume_yes=assume_yes,
            ingest_wait=ingest_wait,
            sbom_path=sbom_path,
            spec_version=spec_version,
            code=code,
            voucher=voucher,
            lang=lang,
            target_env=target_env,
            contact_email=contact_email,
            dry_run=dry_run,
            output=output,
            anonymize=anonymize,
            with_tools=with_tools,
            no_declared_metadata=no_declared_metadata,
            url=url,
        )
    except JochwachtError as exc:
        console.print(f"[red]Error:[/red] {fg(exc)}")
        sys.exit(exc.exit_code)
    except (click.Abort, click.ClickException, click.exceptions.Exit):
        raise
    except Exception as exc:  # noqa: BLE001 — the tool itself broke outside a reader
        # No traceback on the customer's screen, no silent exit: a local
        # diagnosis file and one sentence asking for a mail. Developers get
        # the plain traceback with JOCHWACHT_SBOM_TRACEBACK=1 (the old
        # JOCHWACHT_ spelling still works, see jochwacht_sbom.env).
        if env.get(diagnosis.TRACEBACK_ENV):
            raise
        where = diagnosis.write_report(diagnosis.crash_report(exc), near=path)
        console.print(
            f"[red]Error:[/red] jochwacht-sbom stopped with an internal error "
            f"({type(exc).__name__}) — a defect in the tool, not in your project.",
            soft_wrap=True,
        )
        _print_diagnosis_request(where, fix="so the defect gets fixed")
        console.print(
            f"[dim]Full traceback: {diagnosis.TRACEBACK_ENV}=1[/dim]", soft_wrap=True,
        )
        sys.exit(1)
    if diagnosis.failures():
        # A reader crashed during the run: the bill was written and shown,
        # but it is incomplete — a CI job must see that (Befund 43 parity:
        # a collector defect is never a green run).
        sys.exit(1)


def _print_diagnosis_request(where: Path, *, fix: str) -> None:
    """The one sentence the order asks for: where the file is, what it
    does not contain, and the request to mail it — by hand, never by us."""
    console.print(
        f"Diagnosis written to {fg(where)} — no package names, versions or "
        f"paths; open it and check.",
        soft_wrap=True,
    )
    console.print(
        f"Please mail it to {diagnosis.SUPPORT_ADDRESS} {fix}. Nothing is "
        f"sent automatically.",
        soft_wrap=True,
    )


def _print_reader_failures(
    failures: list[diagnosis.ReaderFailure], where: Path,
) -> None:
    """A reader crashed: say which (by pattern and exception type), say that
    the bill is incomplete, and say whose fault it is — ours."""
    named = ", ".join(
        f"{f.pattern or f.reader or 'run'} ({f.exc_type})" for f in failures
    )
    noun = "reader" if len(failures) == 1 else "readers"
    console.print(
        f"[red]{len(failures)} {noun} failed:[/red] {fg(named)} — the bill of "
        f"materials is INCOMPLETE. A defect in jochwacht-sbom, not in your "
        f"project.",
        soft_wrap=True,
    )
    _print_diagnosis_request(where, fix="so the reader gets fixed")


def _print_default_ending(
    written: Path, n_components: int, path_arg: str, *, updated: bool,
) -> None:
    """The end of the default run — output text, never a question."""
    noun = "component" if n_components == 1 else "components"
    note = " — previous run replaced" if updated else ""
    # soft_wrap: these lines are copied from CI logs and pipes — a command
    # hard-wrapped at 80 columns is a broken command (measured in CI: the
    # long tmp path wrapped the --send line).
    console.print(f"Wrote {fg(written.name)} ({n_components} {noun}){note}.", soft_wrap=True)
    console.print("Nothing was transmitted.", soft_wrap=True)


def _stdin_is_terminal() -> bool:
    """The question before a send is asked only at a terminal."""
    return sys.stdin.isatty()


def _print_leaving_summary(written: Path, n_components: int, base: str, product: str) -> None:
    """What leaves the house: the upload copy exactly as written — the customer
    can open it and see every field before saying yes."""
    noun = "component" if n_components == 1 else "components"
    host = base.split("://", 1)[-1]
    console.print(
        f"\n[bold]This would be sent[/bold] to {fg(host)}: {fg(str(written))} exactly as "
        f"written ({n_components} {noun}; open the file to see every field): the full "
        f"bill with names, versions, licences, CPE, manufacturer and, from a build "
        f"directory, the delivered file names and their SHA-512. Only the text of your "
        f"patches stays local (each is named by its SHA-256), and no absolute path.",
        soft_wrap=True,
    )
    if product:
        console.print(f"  [dim]product: {fg(product)}[/dim]")


def _run(  # noqa: PLR0913 — mirrors the CLI surface
    *,
    path: Path,
    send: bool = False,
    product: str = "",
    release: str = "",
    version_kind: str = "",
    commit: str = "",
    never_send: bool = False,
    assume_yes: bool = False,
    ingest_wait: int = 300,
    sbom_path: Path | None = None,
    code: str,
    voucher: str,
    spec_version: str = SPEC_VERSION,
    lang: str | None = None,
    target_env: str = "",
    contact_email: str,
    dry_run: bool,
    output: Path | None,
    anonymize: bool,
    with_tools: bool,
    no_declared_metadata: bool = False,
    url: str,
) -> None:
    """Execute collect → write the SBOM → show → (offer to send).

    the DEFAULT run
    generates, shows and SAVES — it transmits nothing. Sending is an explicit
    decision: --send, or answering the question after the summary. A code is
    no longer required: only an e-mail address, so the report
    can reach the customer; --voucher stays optional for partner tracking.
    """
    # Uploading now happens ONLY on an explicit request. --dry-run and
    # --output keep their meaning (inspect / offline hand-off).
    if never_send and send:
        console.print(
            "[red]Error:[/red] --no-send and --send contradict each other."
        )
        sys.exit(1)
    uploading = send and not dry_run and output is None
    # A stated label is checked before anything is read or written: a bad one
    # would only be refused by the server (contract of 27).
    label = api.check_release(release)
    if uploading:
        gone = [flag for flag, value in (("--email", contact_email), ("--voucher", voucher),
                                         ("--code", code), ("--url", url))
                if value]
        if gone:
            console.print(
                f"[red]Error:[/red] {', '.join(gone)} belonged to the free report, which is no "
                f"longer offered. --send now sends the SBOM to your Jochwacht subscription: "
                f"the key comes from {api.KEY_ENV}, the address from {api.URL_ENV}.",
                soft_wrap=True,
            )
            sys.exit(1)
    # --send is a promise to transmit: check its preconditions BEFORE scanning,
    # so the customer is not told "error" only after the work is done.
    api_base = api_key = ""
    kind = api.check_kind(version_kind)
    commit = api.check_commit(commit)
    product = api.check_product(product)  # the same name in --dry-run and --send
    if uploading:
        api_base = api.api_base(os.environ.get(api.URL_ENV))
        api_key = api.api_key()
        if not product:
            console.print(
                f"[red]Error:[/red] --send needs the product: --product or {api.PRODUCT_ENV} "
                f"(its id prd_… or its name as in the portal). Nothing was sent.",
                soft_wrap=True)
            sys.exit(1)
        if label and not kind:
            console.print(
                f"[red]Error:[/red] --send needs the kind of the version: --version-kind "
                f"tag (a release, pinned) or branch (replaced by every upload), or "
                f"{api.KIND_ENV}. Nothing was sent.", soft_wrap=True)
            sys.exit(1)

    console.print(
        f"[bold]jochwacht-sbom[/bold] {__version__} — scanning {fg(path.resolve().name)}/")

    # Eine Erklaerungsdatei, die anders heisst, wird NICHT gelesen. Sie
    # stillschweigend zu uebergehen waere das Einzige, was dieses Werkzeug
    # nie tun will: eine von Hand eingetragene Angabe verlieren, ohne es zu
    # sagen. Geprueft wird die FORM, nicht ein bestimmter Name.
    for found, needed in filenames.declaration_file_not_read(path):
        console.print(
            f"[yellow]Note:[/yellow] {fg(found)} is present and is [bold]not[/bold] "
            f"read — this tool only reads {fg(needed)}. Rename it "
            f"([dim]mv {fg(found)} {fg(needed)}[/dim]) or its contents are left out of "
            f"the bill."
        )

    diagnosis.reset()
    from jochwacht_sbom.sbom.markers import parse_target_spec

    target_envs, env_warnings = parse_target_spec(target_env)
    for warnung in env_warnings:
        console.print(f"[yellow]Note:[/yellow] {fg(warnung)}")
    if target_envs:
        console.print(
            f"[dim]Target environments ({len(target_envs)}): "
            f"{fg('; '.join(e.label for e in target_envs))}[/dim]"
        )

    components, stats = collect_components(
        path,
        with_tools=with_tools,
        include_declared_metadata=not no_declared_metadata,
        target_envs=target_envs,
    )
    if not label:
        # Without --release: what is proven, never a guess (coordination,
        # 13.11.2026): the one git tag on HEAD, else the product version the
        # build states when it is not a tool default. Without one the upload
        # is certain to be refused (release_label_missing): refused here,
        # before the copy is written.
        from jochwacht_sbom.release_label import GIT_TAG_SOURCE, derive

        derived, source, why = derive(path, stats)
        if derived:
            label = api.check_release(derived)
            console.print(f"Release label {fg(label)} from {source}.", soft_wrap=True)
            if not kind and source == GIT_TAG_SOURCE:
                kind = "tag"  # proven: the commit carries exactly this tag
            elif uploading and not kind:
                console.print(
                    f"[red]Error:[/red] --send needs the kind of the version: --version-kind "
                    f"tag (a release, pinned) or branch (replaced by every upload), or "
                    f"{api.KIND_ENV}. Nothing was sent.", soft_wrap=True)
                sys.exit(1)
        elif uploading:
            console.print(
                f"[red]Error:[/red] --send needs the release of this version: name it with "
                f"--release (for example 1.4.2) or {api.RELEASE_ENV}, or tag the current "
                f"commit. Looked for: {fg(why)}. Nothing was sent.",
                soft_wrap=True,
            )
            sys.exit(1)
    nicht_geliefert = [c for c in components if c.scope == "excluded"
                       and _marker_reason(c.scope_reason)]
    if nicht_geliefert:
        console.print(
            f"[yellow]{len(nicht_geliefert)} resolution(s) are not shipped into any "
            f"target environment[/yellow] — not counted as yours:"
        )
        # Capped like the send preview: a heavily forked lockfile would
        # otherwise push the rest of the output off the screen.
        sortiert = sorted(nicht_geliefert, key=lambda x: (x.name, x.version))
        for c in sortiert[:15]:
            console.print(f"  [dim]{fg(c.name)} {fg(c.version)}[/dim]")
        if len(sortiert) > 15:
            console.print(
                f"  [dim]… and {len(sortiert) - 15} more (all of them are in "
                f"the bill with their reason)[/dim]"
            )
    # The diagnosis file lives next to the SBOM (order
    # idee-fehlerrueckmeldung-sammler): the project directory, or the
    # directory of --sbom.
    diag_dir = (sbom_path or (path / "sbom.cdx.json")).parent
    failed_readers = diagnosis.failures()
    if failed_readers:
        # "Werkzeug kaputt": a reader crashed on this tree. The run goes on
        # with what the other readers found, says so in red, writes the
        # local diagnosis file, and ends with exit 1 (see main()).
        where = diagnosis.write_report(
            diagnosis.tool_error_report(
                failed_readers, build_files_scanned=stats.build_files_scanned,
            ),
            near=diag_dir,
        )
        _print_reader_failures(failed_readers, where)
    # "Bausystem nicht unterstützt": markers of build systems we do not read
    # yet, counted by our own labels — a roadmap line, never a defect.
    unread = diagnosis.find_unsupported_markers(path)
    # #470: submodules, fetches, west imports, copied libraries, vendor/
    embedded_code = embedded.find_embedded(path)
    # Conditional alternatives travel MARKED, not as components.
    real = [c for c in components if not c.condition]
    conditional = [c for c in components if c.condition]

    for note in stats.go_notes:
        # go list runs offline (G-NET): what it could not resolve without the
        # network is said, and the bill names go.mod's versions as unresolved.
        console.print(f"[yellow]Go:[/yellow] {fg(note)}; the bill lists the go.mod "
                      "requirements instead, versions unresolved.", soft_wrap=True)
    if stats.composer_lock_missing:
        # #372: said at the very end, like the missing Go toolchain
        from jochwacht_sbom.sbom.scanner import COMPOSER_LOCK_MISSING

        click.get_current_context().call_on_close(
            lambda: console.print(f"[yellow]PHP:[/yellow] {COMPOSER_LOCK_MISSING}",
                                  soft_wrap=True))
    if stats.go_tool_missing:
        # #368: said where it is seen — at the very end of the run, whatever
        # path the run takes (bill, --dry-run, --output, --send).
        from jochwacht_sbom.sbom.scanner import GO_TOOL_MISSING, GO_TOOL_TOO_OLD

        # #498: Go installed but older than go.mod asks for is no "missing"
        go_note = (GO_TOOL_TOO_OLD.format(needed=stats.go_needed) if stats.go_needed
                   else GO_TOOL_MISSING)
        click.get_current_context().call_on_close(
            lambda: console.print(f"[yellow]Go:[/yellow] {go_note}", soft_wrap=True))

    if stats.npm_aliases:
        console.print(f"[dim]{stats.npm_aliases} npm lockfile entr(y/ies) under another "
                      "name (alias or override) listed under the real package name; "
                      "the alias is the property jochwacht:npm-alias.[/dim]", soft_wrap=True)
    if stats.scope_raised:
        console.print(f"[dim]{stats.scope_raised} component(s) ship in one place and are "
                      "dev or test material in another: listed as shipped.[/dim]",
                      soft_wrap=True)
    if stats.links_outside:
        # #327: the tool reads only the folder it is given
        console.print(
            "[yellow]Not followed, a link out of the scanned folder:[/yellow] "
            + ", ".join(fg(n) for n in stats.links_outside), soft_wrap=True)
    if stats.requirements_read:
        # #300 (coordination 04.12.2026): every requirements file read is
        # named with its number, so nobody is surprised by what ships.
        console.print(
            f"[dim]pip requirements files read ({len(stats.requirements_read)}): "
            + ", ".join(fg(n) for n in stats.requirements_read)
            + ". Leave one out with a line in .jochwachtignore.[/dim]", soft_wrap=True)
    if stats.pio_extra_missing:
        # #542: named, never "incomplete": PlatformIO reads none either
        console.print(
            f"[dim]PlatformIO extra_configs without a file, PlatformIO reads none "
            f"either ({len(stats.pio_extra_missing)}): "
            + ", ".join(fg(n) for n in stats.pio_extra_missing) + "[/dim]", soft_wrap=True)
    if stats.not_understood_files:
        # #300: the last line of the run, so it is not lost in the middle
        # ("Failed to parse …" stood between other lines, then "Wrote …").
        missing = stats.not_understood_files
        click.get_current_context().call_on_close(lambda: console.print(
            f"[red]Bill incomplete:[/red] {len(missing)} file(s) not read or not understood, what "
            f"they hold is not in the bill: " + "; ".join(fg(n) for n in missing),
            soft_wrap=True))
    if stats.unreadable_files:
        # #327: a file or folder without permission is named, never a crash
        console.print(
            f"[yellow]{len(stats.unreadable_files)} file(s) or folder(s) not read, no "
            f"permission:[/yellow] " + ", ".join(fg(n) for n in stats.unreadable_files),
            soft_wrap=True)
    if unread and (real or stats.build_files_scanned):
        # Read build systems next to unread ones (CMake beside Bazel): what
        # they declare is not in the bill. #300 (kunde5, composer before
        # #372): a closing line like a file not understood, never a dim note
        # in the middle. #469: registered before the empty-bill path, which
        # ends the run early; with no build file read at all that path names
        # the markers itself. No file — the run itself is fine.
        no_reader = diagnosis.format_markers(unread)
        click.get_current_context().call_on_close(lambda: console.print(
            f"[red]Bill incomplete:[/red] build files this collector has no reader for, "
            f"what they declare is not in the bill: {fg(no_reader)} — tell "
            f"{diagnosis.SUPPORT_ADDRESS} if you need it.", soft_wrap=True))
    if stats.lock_unscoped:
        # #491: named at the end; the packages stay, listed as shipped
        unscoped = ", ".join(fg(n) for n in stats.lock_unscoped)
        click.get_current_context().call_on_close(lambda: console.print(
            f"[yellow]Development packages not told apart[/yellow], all listed as "
            f"shipped: {unscoped}.", soft_wrap=True))
    if stats.yocto_scope_unknown:
        # #537 (coordination 05.12.2026): the bill is written, and is
        # incomplete like any other; the closing line says so
        click.get_current_context().call_on_close(lambda: console.print(
            "[red]Bill incomplete:[/red] a Yocto build was found, but which packages its "
            "image installs is unknown (named above); use the build system's SBOM "
            "(INHERIT += \"create-spdx\") or keep the image's manifest beside its "
            "testdata.json.", soft_wrap=True))
    if embedded_code:
        # #470: embedded code that is not read is named on every path, with
        # the way to add it — never only on the empty-bill path.
        items = "; ".join(fg(e) for e in embedded_code)
        click.get_current_context().call_on_close(lambda: console.print(
            f"[red]Bill incomplete:[/red] embedded code this collector does not read "
            f"yet, not in the bill: {items} — declare what you ship of it in "
            "jochwacht-deps.yaml.", soft_wrap=True))
    for warning in stats.build_warnings:
        # What a build directory could not prove is said, never only logged
        # (SY1), also when nothing else was found: a Yocto build behind a
        # link out of the folder must not vanish without a word.
        console.print(f"[yellow]Build directory:[/yellow] {fg(warning)}", soft_wrap=True)

    if not real:
        # An empty report is the worst possible answer — but WHY it is empty
        # differs, and telling a CMake customer "no build system found" when
        # their CMakeLists.txt was read is the Befund-42 mistake (describing
        # the tool, not their project). Three cases, three texts — and a
        # fourth: a Yocto build that was found, but whose image's packages are
        # unknown (sicherheit-2 H2), is not "no build system".
        if stats.yocto_scope_unknown:
            console.print(
                "[yellow]A Yocto build was found, but which packages its image "
                "installs is unknown[/yellow] (named above): the bill lists none "
                "of them and is INCOMPLETE.\n"
                "Keep the image's manifest beside its testdata.json in "
                "deploy/images/<machine>/, as bitbake writes them, and re-run.",
                soft_wrap=True,
            )
        elif stats.build_files_scanned == 0:
            console.print(
                "[yellow]No supported build system found in this directory."
                "[/yellow]\n"
                "Recognised: Conan, vcpkg, CMake, Cargo, npm/yarn/pnpm, Python "
                "(pip/poetry/uv/pipenv), Go, Maven/Gradle, PHP (composer), Alire, Zephyr "
                "(west.yml), FPGA projects (Vivado/Libero/Quartus) — and "
                "Yocto/Buildroot BUILD OUTPUT, and unpacked Debian or Alpine images "
                "(the package lists var/lib/dpkg/status, lib/apk/db/installed).\n"
                "For a container image: unpack it (docker export <container> | tar -x "
                "-C rootfs) and run the check in rootfs.\n"
                "For Yocto/Buildroot: run the check in your BUILD directory "
                "(it reads deploy/images/*.manifest resp. "
                "legal-info/manifest.csv), not in the recipe source tree.\n"
                "For proprietary components without a package manager: declare "
                "them once in jochwacht-deps.yaml and re-run.\n"
                "Adjust exclusions via a committed .jochwachtignore."
            )
        elif any(c.ecosystem == "cmake" for c in conditional):
            # Build files WERE read; the default build has no components, but
            # optional backends are available behind a build option. #537:
            # the CMake text only for CMake options (a PlatformIO project
            # whose every library is per board is no OpenSSL-or-LibreSSL case)
            names = ", ".join(sorted(c.name for c in conditional)[:4])
            console.print(
                "[yellow]No components in the DEFAULT build.[/yellow]\n"
                f"{len(conditional)} optional backend(s) are available behind "
                f"a build option ({fg(names)}): no default build contains them, "
                "and mutually exclusive ones (OpenSSL or LibreSSL) never both "
                "ship.\n"
                "Configure the build once (e.g. `cmake -S . -B build "
                "-DWITH_SSL=ON`) so jochwacht-sbom reads which you actually "
                "use, or declare it in jochwacht-deps.yaml."
            )
        elif conditional:
            # #537: only conditional ones, none from CMake (PlatformIO boards,
            # ESP-IDF rules, Buildroot defconfigs): the count line and the
            # bill below name them
            pass
        elif stats.not_understood_files:
            # #300: a file was not understood, so "nothing declared" and
            # "plausible" would describe a project the tool did not read.
            console.print(
                "[yellow]No components found in what could be read.[/yellow]\n"
                f"Read {stats.build_files_scanned} build file(s); "
                f"{len(stats.not_understood_files)} of them could not be understood "
                "(named at the end)."
            )
        elif unread or embedded_code:
            # #469: build files were read, but others have no reader (an
            # ESP-IDF idf_component.yml naming lvgl), or code is embedded
            # without a package manager (#470): "nothing declared" and
            # "plausible" would describe a project the tool did not read.
            console.print(
                "[yellow]No components found in what could be read.[/yellow]\n"
                f"Read {stats.build_files_scanned} build file(s); what this collector "
                "does not read is named at the end."
            )
        else:
            # Build files read, genuinely nothing — self-contained.
            console.print(
                "[yellow]No external components found.[/yellow]\n"
                f"Read {stats.build_files_scanned} build file(s) "
                f"({', '.join(stats.ecosystems) or 'no package manager'}); "
                "no third-party packages are declared. For a self-contained "
                "library that is plausible.\n"
                "If you link system libraries via `-l` or vendor foreign code "
                "(third_party/, vendor/), declare it in jochwacht-deps.yaml — "
                "or configure the build once (e.g. `cmake -S . -B build`) so "
                "jochwacht-sbom can read build/CMakeCache.txt.\n"
                "Adjust exclusions via a committed .jochwachtignore."
            )
        if stats.build_files_scanned == 0 and unread:
            # Nothing we read, but something we recognise: the file names
            # only which of OUR labels were seen and how often — the
            # customer's file names stay on the customer's disk.
            where = diagnosis.write_report(
                diagnosis.unsupported_build_report(
                    unread, build_files_scanned=stats.build_files_scanned,
                ),
                near=diag_dir,
            )
            console.print(
                f"Build-system markers seen that jochwacht-sbom does not read "
                f"yet: {fg(diagnosis.format_markers(unread))}.",
                soft_wrap=True,
            )
            _print_diagnosis_request(
                where, fix="if you want your build system supported",
            )
        # A read build system that yields nothing (self-contained) or only
        # conditional backends is a VALID result, not a failure — a clean
        # library run in CI must not fail (Befund 44 follow-up). Only "no
        # build system found at all" stays exit 2 — and a crashed reader
        # is an error before anything else.
        if failed_readers:
            sys.exit(1)
        if stats.build_files_scanned == 0 and not stats.yocto_scope_unknown:
            sys.exit(2)
        # #537 (coordination 05.12.2026): build files were read, so the run
        # ends like every other — "Found 0 components (+n conditional)" and
        # the bill written; never exit 0 without a file.

    # #537: the conditional ones' ecosystems too (IRremoteESP8266: platformio)
    counted_ecosystems = sorted({*stats.ecosystems,
                                 *(c.ecosystem for c in conditional if c.ecosystem)})
    console.print(
        f"Found [bold]{len(real)}[/bold] components "
        # #525 (coordination 05.12.2026): the count names the conditional
        # ones too, nothing of the bill is missing from it
        f"{f'+{len(conditional)} conditional ' if conditional else ''}"
        f"({', '.join(counted_ecosystems) or 'no ecosystem info'}) "
        f"in {stats.build_files_scanned} build files."
    )
    _say_copied(real)
    if stats.own_project_entries:
        own = stats.own_project_entries
        # #431: a multi-module Maven tree names dozens (dcm4che: 90) — the
        # number and the first names, never a screen of them
        shown = ", ".join(own) if len(own) <= 5 else (
            f"{len(own)} entries ({', '.join(own[:3])} and {len(own) - 3} more)")
        console.print(
            f"[dim]Not counted as a component, the project itself: {fg(shown)}[/dim]",
            soft_wrap=True,
        )
    if conditional:
        names = ", ".join(sorted(c.name for c in conditional)[:4])
        console.print(
            f"[dim]{len(conditional)} conditional alternative(s) behind build "
            f"options ({fg(names)}) — marked, not counted, not gating. Configure "
            f"the build to resolve which is used.[/dim]"
        )
    for src in stats.build_output_sources:
        console.print(f"[dim]Build output: {fg(src)}[/dim]")
    if stats.buildroot_source_skipped:
        # Buildroot's own tooling (kconfig, utils/) is not the product: named,
        # never silent (suite-c, Abweichung 3).
        console.print(
            "[dim]Buildroot source not scanned (its build is read instead): "
            f"{fg(', '.join(stats.buildroot_source_skipped))}[/dim]", soft_wrap=True)
    if stats.oversized_files:
        # a skipped file is named in the result, never only a log line
        console.print(
            f"[yellow]{len(stats.oversized_files)} file(s) not read, over 64 MiB:[/yellow] "
            + ", ".join(fg(n) for n in stats.oversized_files), soft_wrap=True)
    mehrfach = len(real) - len({c.name.lower() for c in real})
    if mehrfach:
        console.print(
            f"[dim]{mehrfach} additional version(s) of already-listed "
            f"packages included — nested second versions are often the "
            f"vulnerable ones.[/dim]"
        )

    # Two different reasons end up as scope="excluded" and they must not be
    # conflated: test/example material and dev tooling on one side, a PEP 508
    # marker that no target environment reaches on the other. Calling the
    # second one "test material" would be a false statement about the
    # customer's project.
    marker_aus = sum(1 for c in components
                     if c.scope == "excluded" and _marker_reason(c.scope_reason))
    material_aus = sum(
        1 for c in components if c.scope == "excluded" and not c.scope_reason
    )
    # A dependency group, a poetry group, a requirements file named as
    # development material (#300: querybook requirements/dev.txt): the
    # project's own word, never "no target environment".
    benannt_aus = sum(1 for c in components if c.scope == "excluded" and c.scope_reason
                      and not _marker_reason(c.scope_reason))
    if benannt_aus:
        console.print(
            f"[dim]{benannt_aus} component(s) marked scope=excluded as development "
            f"material the project names so (dependency group, requirements file) — "
            f"listed, never gating. The reason is in the bill as "
            f"jochwacht:not-shipped-reason.[/dim]"
        )
    if material_aus:
        # #487: the folders that decided it, so a wrong one is seen
        folders = sorted({c.properties["excluded-folder"] for c in components
                          if c.scope == "excluded" and not c.scope_reason
                          and (c.properties or {}).get("excluded-folder")})
        named = ", ".join(fg(f) for f in folders[:3]) + (
            f" and {len(folders) - 3} more" if len(folders) > 3 else "")
        console.print(
            f"[dim]{material_aus} component(s) from test/example "
            f"directories{f' ({named})' if folders else ''} or dev tooling marked "
            f"scope=excluded — listed, never gating. Adjust via "
            f".jochwachtignore.[/dim]", soft_wrap=True,
        )
    if marker_aus:
        console.print(
            f"[dim]{marker_aus} component(s) marked scope=excluded because no "
            f"target environment reaches them — listed, never gating. The "
            f"reason is in the bill as jochwacht:not-shipped-reason.[/dim]"
        )
    declared = sum(1 for c in components if c.source_type == "declared")
    if declared and not no_declared_metadata:
        console.print(
            f"[dim]{declared} component(s) from jochwacht-deps.yaml include the "
            f"supplier/license/purl/cpe you declared there "
            f"(--no-declared-metadata to withhold, --dry-run to inspect).[/dim]"
        )

    # #319 (e): what the bill lacks of the required fields, said plainly.
    # Licence and checksum come only from what the project states (lockfile,
    # build); the dependency graph is the suite's (Ivan, 11.09.2026).
    no_licence = sum(1 for c in real if not (c.local_license or c.license))
    per_file = sum(1 for c in real if not c.local_hashes and c.local_file_hashes
                   and not c.local_file_hashes_unnamed)
    unnamed = sum(1 for c in real if not c.local_hashes and c.local_file_hashes
                  and c.local_file_hashes_unnamed)
    no_hash = sum(1 for c in real if not c.local_hashes and not c.local_file_hashes
                  and not c.delivered_files)
    if no_licence or no_hash:
        # Said of the bill, not of the project (0.22.0-a): a lockfile may
        # state what no reader takes over yet.
        console.print(
            f"Not in the bill: {no_licence} of {len(real)} component(s) "
            f"without a licence, {no_hash} without a checksum.", soft_wrap=True)
    _say_without_version(real, stats.requirements_incomplete, stats.version_managed)
    for parent in stats.pom_parents_unread:
        # #509: named, never fetched, never read above the scanned folder
        console.print(f"Maven: parent {fg(parent)} not read: the versions and "
                      f"properties it sets stay open (jochwacht:not-resolved-reason).",
                      soft_wrap=True)
    _say_recipes(components)
    from jochwacht_sbom.collector import GO_SUM_NOTE, IDF_LOCK_NOTE, YARN_BERRY_NOTE

    if GO_SUM_NOTE in stats.checksums_not_read:
        # #417 (coordination 04.12.2026): h1: is no checksum of a file
        console.print(
            "go.sum states the Go directory hash (h1:), no checksum of a file: it stands "
            "as the property jochwacht:go-h1, the Go components count as without a "
            "checksum.", soft_wrap=True)
    if IDF_LOCK_NOTE in stats.checksums_not_read:
        # #524: as go.sum's h1: (#417), a hash over files, no checksum of one
        console.print(
            "dependencies.lock (ESP-IDF) states the component manager's hash over a "
            "component's files (component_hash), no checksum of a file: it stands as the "
            "property jochwacht:idf-component-hash, those components count as without a "
            "checksum.", soft_wrap=True)
    if YARN_BERRY_NOTE in stats.checksums_not_read:
        console.print(
            "yarn.lock (Yarn Berry) states checksums of yarn's own cache archive, not of "
            "the published package: not taken over.", soft_wrap=True)
    if per_file:
        # 0.22.0-a: stated, but per wheel, not for the package as a whole
        console.print(
            f"{per_file} component(s) with a checksum per file (wheels for several "
            f"platforms, no sdist), none for the package as a whole: not in the bill.",
            soft_wrap=True)
    if unnamed:
        # #510: requirements --hash and Pipfile.lock name no file; whether an
        # sdist is among them is not stated (warehouse: 271)
        console.print(
            f"{unnamed} component(s) with several checksums without file names "
            f"(requirements --hash, Pipfile.lock): which one is the package's is not "
            f"stated, none in the bill.", soft_wrap=True)
    console.print("[dim]The bill holds no dependency graph (CycloneDX dependencies): "
                  "this collector does not read one.[/dim]", soft_wrap=True)

    if dry_run or output is not None:
        # #317: what --dry-run shows and --output writes is what --send
        # uploads — the same function with the same input, byte for byte.
        # Only serialNumber and timestamp are new on every run.
        ignored = [flag for flag, value in (("--anonymize", anonymize), ("--lang", lang),
                                            ("--email", contact_email),
                                            ("--voucher", voucher), ("--code", code)) if value]
        if ignored:
            console.print(
                f"[dim]{', '.join(ignored)} belonged to the free report and changes nothing "
                f"here; the upload never names the scanned folder.[/dim]", soft_wrap=True)
        data = upload_bytes(components, stats, product=product, spec_version=spec_version,
                            release=label)
        if dry_run:
            console.print(
                "[dim]-- the SBOM that --send would upload (nothing was sent); serialNumber "
                "and timestamp are new on every run: --[/dim]", soft_wrap=True)
            if not product and not (stats.build_product and stats.build_product[0]):
                # #302 (kunde1): a stand-in is said as one
                console.print(
                    f"[dim]metadata.component.name \"{UPLOAD_PRODUCT_FALLBACK}\" stands in "
                    f"for the product: the build names none and no --product is given "
                    f"(the upload never names the scanned folder).[/dim]", soft_wrap=True)
            _write_stdout(data)
            console.print(f"[dim]Privacy notice: {_PRIVACY_URL}[/dim]")
            return
        if output is not None:
            from jochwacht_sbom.safe_write import write_file

            write_file(output, data)  # never through a link (S3)
            console.print(
                f"[green]Wrote {fg(output)}: the SBOM that --send would upload "
                f"(nothing was sent).[/green]", soft_wrap=True)
        return

    # --- The default: the customer's own result, written locally ----------
    # Generate → show → save. Nothing is transmitted here (order
    # collector-transparent-machen). An existing SBOM is never silently
    # overwritten — an earlier bill is evidence.
    # The bill belongs to the project that was scanned, not to whatever
    # directory the tool was invoked from (`jochwacht-sbom /path/to/proj`
    # must leave the SBOM in /path/to/proj). --sbom overrides explicitly.
    target = sbom_path or (path / "sbom.cdx.json")
    updated = classify_existing(target) == "own"
    written = write_cyclonedx(
        target,
        components,
        stats,
        project_name=path.resolve().name,
        spec_version=spec_version,
        release=label,
    )
    path_arg = "." if path.resolve() == Path.cwd().resolve() else str(path)

    if not send:
        # The default run ends in text, TTY or not — no question. Sending
        # is a decision the customer makes with --send.
        _print_default_ending(written, len(components), path_arg, updated=updated)
        return

    # --- The send path: show what leaves the house, then ask -------------
    # The upload is the full bill (0.21, Ivan: "volle sbom immer!") without
    # patch texts and without the folder's name. It is written first, so the
    # customer can open exactly what is sent.
    from jochwacht_sbom.safe_write import ensure_folder, write_file

    upload_copy = path / ".jochwacht" / "sent.cdx.json"
    ensure_folder(upload_copy.parent)  # never through a symbolic link (sicherheit-2, S1)
    write_file(upload_copy, upload_bytes(components, stats, product=product,
                                         spec_version=spec_version, release=label), fresh=True)
    n_sent = len(components)
    if not assume_yes:
        _print_leaving_summary(upload_copy, n_sent, api_base, product)
        if _stdin_is_terminal():
            if not click.confirm("Send this SBOM to Jochwacht?", default=False):
                console.print("[yellow]Nothing was sent.[/yellow]")
                _print_default_ending(written, len(components), path_arg, updated=updated)
                return
        else:
            # R5 (coordination, 04.12.2026): --send shows the list and asks.
            # Without a terminal there is nobody to ask, so nothing is sent;
            # a pipeline says --yes. Until 0.21.2 this path sent anyway.
            console.print(
                "[red]Error:[/red] No terminal for the question: nothing was sent. "
                "In CI, give --yes explicitly.", soft_wrap=True)
            click.get_current_context().exit(2)
    if not commit:
        from jochwacht_sbom.release_label import git_head

        commit = git_head(path)
    version = api.UploadVersion(label=label, kind=kind, commit=commit, built_at=api.built_now())
    client = api.Client(api_base, api_key)
    answer = client.upload(upload_copy.read_bytes(), product=product, version=version)
    if assume_yes:
        # --yes asks nothing, but still says which file left the house.
        console.print(
            f"uploaded: {fg(upload_copy.relative_to(path).as_posix())} "
            f"({n_sent} components)", soft_wrap=True)
    # #407: accepted is not read in; the result comes from the upload's status.
    answer = api.wait_for_ingest(
        client, answer, wait=ingest_wait,
        progress=lambda line: console.print(f"[dim]{fg(line)}[/dim]", soft_wrap=True))
    kept = api.save_last_upload(path, api_base, answer, components=n_sent)
    state = answer.get("state")
    if state == api.INGEST_FAILED:
        console.print(f"[red]Error:[/red] {fg(api.ingest_failed_line(answer))}",
                      soft_wrap=True)
        click.get_current_context().exit(api.EXIT_INGEST_FAILED)
    if state == api.INGESTING:
        console.print(
            f"[green]Sent.[/green] Upload {fg(str(answer.get('sbom_upload_public_id', '?')))} "
            f"accepted, not yet read in after {ingest_wait} s. The result and the light: "
            f"[bold]jochwacht-sbom status --wait 600[/bold] in this directory.",
            soft_wrap=True)
        return
    if answer.get("confirmation_pending") is True:
        # #407: up to 0.22 the answer 409 sbom_correction_pending of the send;
        # now a result of the status, with the same exit code 1.
        console.print(f"[red]Error:[/red] {fg(api.confirmation_line(answer))}",
                      soft_wrap=True)
        click.get_current_context().exit(1)
    _print_upload_answer(answer, kept.relative_to(path), n_sent)


def _write_stdout(data: bytes) -> None:
    """The bytes of --dry-run on standard output. #302 (kunde1, exit 120
    without a word; 0.22 called it "a defect in the tool"): a reader that
    closes the pipe early (``| head``) or a full device is said as such,
    exit 1, no diagnosis file."""
    try:
        sys.stdout.flush()
        sys.stdout.buffer.write(data)   # the bytes themselves, never re-formatted
        sys.stdout.buffer.flush()
    except OSError as exc:
        # Python would fail again flushing stdout at exit (exit 120)
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
        why = exc.strerror or type(exc).__name__
        console.print(
            f"[red]Error:[/red] the SBOM of --dry-run could not be written to the standard "
            f"output ({fg(why)}): its reader closed it early (a pipe into head?) or the "
            f"device is full. The output is incomplete; nothing was sent. The whole "
            f"upload as a file: --output FILE.", soft_wrap=True)
        sys.exit(1)


def _say_copied(real: list[CheckComponent]) -> None:
    """#476: copied libraries, each with the version its file states and
    where; that version is the file's, the release may differ."""
    from jochwacht_sbom.sbom.copied import FILE_VERSION_NOTE, NO_VERSION

    # a checked-out submodule's version from its files says the same
    copies = [c for c in real if {"copied-source", "version-note"} & set(c.properties or {})]
    if not copies:
        return
    items = []
    for c in copies[:6]:
        where = c.properties.get("version-source", "")
        if c.version:
            items.append(f"{fg(c.name)} {fg(c.version)} ({fg(where)})")
        else:
            items.append(f"{fg(c.name)} in {fg(c.properties.get('copied-source', ''))} "
                         f"without a version ({NO_VERSION})")
    more = f"; and {len(copies) - 6} more" if len(copies) > 6 else ""
    kinds = {"copied libraries" if "copied-source" in c.properties else "submodules"
             for c in copies}
    label = " and ".join(sorted(kinds)).capitalize()
    console.print(f"{label} ({len(copies)}), {FILE_VERSION_NOTE}: "
                  + "; ".join(items) + more + ".", soft_wrap=True)


def _say_recipes(components: list[CheckComponent]) -> None:
    """#525: recipes and packages of image build systems, declared only."""
    from jochwacht_sbom.sbom import recipes

    kinds: dict[str, int] = {}
    for comp in components:
        kind = comp.properties.get(recipes.RECIPE_PROPERTY, "")
        if kind:
            kinds[kind] = kinds.get(kind, 0) + 1
    sources = {"yocto": "Yocto: INHERIT += \"create-spdx\"",
               "buildroot": "Buildroot: make show-info | utils/generate-cyclonedx",
               "openwrt": "OpenWrt: CONFIG_JSON_CYCLONEDX_SBOM"}
    for kind in sorted(kinds):
        console.print(
            f"{kinds[kind]} {kind} recipe(s)/package(s) declared, not resolved (scope "
            f"optional): whether and in which version the image holds them, the build "
            f"decides. Use the build system's SBOM ({sources[kind]}), or run this tool "
            f"in the build directory.", soft_wrap=True)


def _say_without_version(real: list[CheckComponent], incomplete: list[str],
                         managed: list[str] | None = None) -> None:
    """#301: how many components carry no version, and why where the bill
    knows it — a range (package.json without lockfile), a Maven property the
    pom.xml does not set, a requirement line pip refuses. Never a guess."""
    from jochwacht_sbom.collector import is_placeholder
    from jochwacht_sbom.sbom.scanner import is_version_range

    without = [c for c in real if not c.version]
    if not without:
        return
    ranges = [c for c in without if is_version_range(c.declared_range)
              and not is_placeholder(c.declared_range)]
    props = [c for c in without if is_placeholder(c.declared_range)]
    # #472: a west module, a fetch or a git source that follows a branch
    branches = [c for c in without if c.declared_range.startswith("branch:")]
    why: list[str] = []
    if branches:
        first = branches[0]
        why.append(f"{len(branches)} follow a branch ({fg(first.name)} "
                   f"{fg(first.declared_range)}): no fixed version, what is built "
                   f"changes with the branch")
    if ranges:
        npm = [c for c in ranges if c.ecosystem == "npm"]
        first = (npm or ranges)[0]
        why.append(f"{len(ranges)} declared only as a range ({fg(first.name)} "
                   f"{fg(first.declared_range)}), not as the version installed")
        if npm:
            # #301 (kunde3, oref0): package.json names ranges; the installed
            # version stands only in a lockfile
            why.append(f"for npm ({len(npm)}) only a lockfile (package-lock.json, "
                       f"yarn.lock, pnpm-lock.yaml) gives exact versions")
    if props:
        first = props[0]
        why.append(f"{len(props)} with a property the pom.xml does not set ({fg(first.name)} "
                   f"{fg(first.declared_range)}; a parent POM is not read)")
    # coordination 05.12.2026 (dcm4che: 15 of 22): a pom.xml dependency
    # without <version> takes it from a parent POM's dependencyManagement or
    # an imported BOM's
    in_pom = set(managed or ())
    bare = [c for c in without if c.ecosystem == "maven" and not c.declared_range
            and c.name in in_pom]
    if bare:
        why.append(f"{len(bare)} without a version in the pom.xml ({fg(bare[0].name)}): "
                   f"the version comes from a parent POM's dependencyManagement or an "
                   f"imported BOM, which this collector does not resolve")
    console.print(f"Without a version: {len(without)} of {len(real)} component(s)"
                  + (f"; {'; '.join(why)}." if why else "."), soft_wrap=True)
    if incomplete:
        console.print(
            f"[yellow]Incomplete:[/yellow] pip refuses {len(incomplete)} requirement "
            f"line(s), listed without a version: " + ", ".join(fg(n) for n in incomplete),
            soft_wrap=True)


def _marker_reason(reason: str) -> bool:
    """Whether a not-shipped reason is a PEP 508 marker no declared target
    environment reaches (sbom/markers.py, scanner), not a named dev group."""
    return "target environment" in reason


def _print_upload_answer(answer: dict[str, object], kept: Path | None,
                         n_sent: int | None, *, lead: str = "[green]Sent.[/green]") -> None:
    """What the service received (UploadResult) — never what it found.
    *kept* None: the lines of ``status``, without the pointer to it."""
    upload_id = fg(str(answer.get("sbom_upload_public_id", "?")))
    where = (f"version {fg(str(answer.get('label', '?')))} ({fg(str(answer.get('kind', '?')))}) "
             f"of {fg(str(answer.get('product_public_id', '?')))}")
    if answer.get("unchanged") is True:
        console.print(f"{lead} Upload {upload_id}: {where} — the same content "
                      f"as the SBOM in force; nothing new stored.", soft_wrap=True)
    else:
        many = f", {n_sent} components" if n_sent is not None else ""
        console.print(
            f"{lead} Upload {upload_id}: {where}{many} "
            f"({fg(str(answer.get('added', 0)))} added, "
            f"{fg(str(answer.get('removed', 0)))} removed against the SBOM in force).",
            soft_wrap=True)
    if answer.get("replaced") is True and answer.get("unchanged") is not True:
        # #394: replacing the bill of an existing version is said in its own
        # line, not only in the counts; a tag in the field never gets here
        # (it waits for the portal, 409 sbom_correction_pending).
        console.print(
            f"[yellow]Replaced:[/yellow] the SBOM in force of version "
            f"{fg(str(answer.get('label', '?')))} ({fg(str(answer.get('removed', 0)))} "
            f"removed, {fg(str(answer.get('added', 0)))} added). A branch or a tag in "
            f"development may be replaced; a tag in the field waits for the portal.",
            soft_wrap=True)
    if answer.get("check_deferred") is True:
        console.print("The uploads of this product for today are used up: the SBOM counts, "
                      "its TR-03183 check waits.", soft_wrap=True)
    href = answer.get("light_href")
    if href and kept is not None:
        console.print(
            f"The light: [bold]jochwacht-sbom status[/bold] in this directory "
            f"(answer kept in {fg(str(kept))}), or "
            f"jochwacht-sbom status --status-href {fg(str(href))}",
            soft_wrap=True,
        )


@click.command(context_settings={"help_option_names": ["-h", "--help"]})
@click.option("--wait", type=click.IntRange(min=0), default=600, show_default=True,
              help="Seconds to wait while the upload is read in or the version compared "
              "(503) or the "
              "key's call limit is reached (429), asking again after Retry-After. "
              "0 asks once.")
@click.option("--purpose", type=click.Choice(api.PURPOSES), default=None,
              help="build: the light never refuses (exit 0 with the light as a "
              "warning). release: exit 1 when the version must not be released. "
              "Default: JOCHWACHT_PURPOSE, else release for a tag and build for a branch.")
@click.option("--preliminary", is_flag=True, hidden=True,
              help="Gone: the light counts only reviewed findings (ends with a message).")
@click.option("--status-href", default="",
              help="The light address of the upload (light_href in its answer), when "
              ".jochwacht/last-upload.json is not in this directory.")
@click.option("--product", default=lambda: os.environ.get(api.PRODUCT_ENV, ""),
              show_default="JOCHWACHT_PRODUCT",
              help="Without a saved upload: the product's id prd_…, together with "
              "--release, asks the light of that version.")
@click.option("--release", default=lambda: (os.environ.get(api.RELEASE_ENV, "")
                                            or os.environ.get(api.VERSION_ENV, "")),
              show_default="JOCHWACHT_RELEASE or JOCHWACHT_VERSION",
              help="Without a saved upload: the label of the version, with --product.")
@click.option("--project-dir", type=click.Path(file_okay=False, path_type=Path),
              default=Path("."), show_default=True,
              help="Where .jochwacht/last-upload.json lies (the directory --send ran in).")
def status_command(wait: int, purpose: str | None, preliminary: bool, status_href: str,
                   product: str, release: str, project_dir: Path) -> None:
    """The light of the version you sent, for a pipeline.

    Exit 0: the light (green, yellow, orange or red; with purpose build it
    never refuses). Exit 1: purpose release and the version must not be
    released. Exit 2: an error, a later upload replaced this one, a change
    that waits for a person to confirm it in the portal, or the upload is
    still read in or compared when --wait is over. Exit 3:
    Jochwacht could not read the upload in (ingest_failed, with its reason);
    the SBOM in force stays monitored. The ready line of the
    answer is always printed. The key comes from JOCHWACHT_API_KEY.
    """
    try:
        if preliminary:
            msg = ("--preliminary is gone: the light counts only reviewed findings; a "
                   "match under review keeps it at least yellow.")
            raise api.ApiError(msg)
        href: str | None = status_href or None
        kind = ""
        components = 0   # of the saved upload, for the progress line
        upload: dict[str, object] | None = None   # saved answer under #407
        # The address comes only from JOCHWACHT_API_URL or the default — never
        # from the saved file: a checked-in .jochwacht/last-upload.json of a
        # foreign repository would otherwise send the key to its host.
        base = api.api_base(os.environ.get(api.URL_ENV))
        # The saved upload wins over JOCHWACHT_PRODUCT, which a pipeline sets for
        # the send anyway; the light of a version is asked when --product is
        # given on the command line, or when there is no saved upload.
        source = click.get_current_context().get_parameter_source("product")
        by_version = bool(product) and (
            source == click.core.ParameterSource.COMMANDLINE
            or not (project_dir / api.LAST_UPLOAD).exists())
        if href is None and not by_version:
            saved = api.load_last_upload(project_dir)
            saved_url = str(saved.get("api_url") or "").rstrip("/")
            if saved_url and saved_url != base:
                msg = (f"{api.LAST_UPLOAD} names {saved_url}, but the address in use is "
                       f"{base} ({api.URL_ENV} or the default). Nothing was sent; set "
                       f"{api.URL_ENV} if that address is yours, or give --status-href.")
                raise api.ApiError(msg)
            answer = saved.get("answer")
            if isinstance(saved.get("components"), int):
                components = saved["components"]
            if isinstance(answer, dict):
                href = answer.get("light_href") or None
                kind = str(answer.get("kind") or "")
                if "state" in answer:
                    upload = answer
            if href is None:
                msg = (f"{api.LAST_UPLOAD} holds no light address (light_href); send again "
                       f"with this version of jochwacht-sbom.")
                raise api.ApiError(msg)
        else:
            kind = api.check_kind(os.environ.get(api.KIND_ENV, ""))
        chosen = (purpose or os.environ.get(api.PURPOSE_ENV, "").strip().lower()
                  or ("release" if kind == "tag" else "build"))
        path = api.status_path(href, product=product if by_version else "", label=release,
                               purpose=chosen, base=base)
        client = api.Client(base, api.api_key())
        say = lambda line: console.print(f"[dim]{fg(line)}[/dim]", soft_wrap=True)  # noqa: E731
        left = float(wait)
        if upload is not None:
            # #407: the state of the upload first (status_href), then the light.
            started = time.monotonic()
            upload = api.wait_for_ingest(client, upload,
                                         wait=wait, progress=say)
            left = max(0.0, wait - (time.monotonic() - started))
            if upload.get("state") == api.INGEST_FAILED:
                result = api.StatusResult(api.EXIT_INGEST_FAILED,
                                          api.ingest_failed_line(upload))
            elif upload.get("state") == api.INGESTING:
                result = api.StatusResult(2, api.not_yet_ingested(wait))
            else:
                if upload.get("confirmation_pending") is True:
                    console.print(fg(api.confirmation_line(upload)), soft_wrap=True)
                else:
                    _print_upload_answer(upload, None, None, lead="Ingested.")
                result = None
        else:
            result = None
        if result is None:
            result = api.wait_for_status(
                client, path=path, wait=left, components=components, progress=say)
    except api.ApiError as exc:
        console.print(f"[red]Error:[/red] {fg(exc)}", soft_wrap=True)
        sys.exit(2)
    except Exception as exc:  # noqa: BLE001 — every error is exit 2, never "red"
        # No traceback and no message: the message of a library error may
        # carry a header value, the key among them.
        console.print(
            f"[red]Error:[/red] jochwacht-sbom status stopped with an internal error "
            f"({type(exc).__name__}). Nothing about your key is shown.", soft_wrap=True)
        sys.exit(2)
    _stdout.print(fg(result.line), soft_wrap=True)
    sys.exit(result.exit_code)


def entry(argv: list[str] | None = None) -> None:
    """The console script: ``jochwacht-sbom status …`` reads the light, every
    other call reads the build. A project directory named ``status`` is given
    as ``./status``."""
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "status":
        status_command(args[1:], prog_name="jochwacht-sbom status")
    else:
        main(args, prog_name="jochwacht-sbom")


if __name__ == "__main__":
    entry()


