"""``jochwacht-sbom status``: the light of the version that was sent, and
the lines that say what the service received (moved out of cli.py with
#606, ADR 0001: a file above 350 lines that is changed is split)."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import click

from jochwacht_sbom import api
from jochwacht_sbom.core.log import SafeConsole, fg
from jochwacht_sbom.send_input import SendVersion

console = SafeConsole(stderr=True)
_stdout = SafeConsole(soft_wrap=True)


def print_upload_answer(answer: dict[str, object], kept: Path | None,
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
              "Default: JOCHWACHT_PURPOSE, else release for a release (--release) and "
              "build for a branch (--branch).")
@click.option("--preliminary", is_flag=True, hidden=True,
              help="Gone: the light counts only reviewed findings (ends with a message).")
@click.option("--status-href", default="",
              help="The light address of the upload (light_href in its answer), when "
              ".jochwacht/last-upload.json is not in this directory.")
@click.option("--product", default=lambda: os.environ.get(api.PRODUCT_ENV, ""),
              show_default="JOCHWACHT_PRODUCT",
              help="Without a saved upload: the product's id prd_…, together with "
              "--release or --branch, asks the light of that version.")
@click.option("--release", default=lambda: os.environ.get(api.RELEASE_ENV, ""),
              show_default="JOCHWACHT_RELEASE",
              help="Without a saved upload: the release, with --product.")
@click.option("--branch", default=lambda: os.environ.get(api.BRANCH_ENV, ""),
              show_default="JOCHWACHT_BRANCH",
              help="Without a saved upload: the running state (branch), with --product.")
@click.option("--project-dir", type=click.Path(file_okay=False, path_type=Path),
              default=Path("."), show_default=True,
              help="Where .jochwacht/last-upload.json lies (the directory --send ran in).")
def status_command(wait: int, purpose: str | None, preliminary: bool, status_href: str,
                   product: str, release: str, branch: str, project_dir: Path) -> None:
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
        kind = label = ""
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
            # --release (tag) or --branch (branch), never both (send_input.py)
            label, kind = SendVersion.named(release, branch)
        chosen = (purpose or os.environ.get(api.PURPOSE_ENV, "").strip().lower()
                  or ("release" if kind == "tag" else "build"))
        path = api.status_path(href, product=product if by_version else "", label=label,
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
                    print_upload_answer(upload, None, None, lead="Ingested.")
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
