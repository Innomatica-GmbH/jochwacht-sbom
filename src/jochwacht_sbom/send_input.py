"""What a send names, checked before any request: the product, the version
and the commit (moved out of api.py, ADR 0001).

The version (Ivan, 07.12.2026, for 0.23.0): --send always needs exactly one
of --release <version> (a fixed release such as 3.3.3, sent as kind tag) or
--branch <name> (a running state such as develop or bugfix/test123, sent as
kind branch and replaced by every upload). Both or neither: nothing is sent.
The version is never derived for an upload. The API is unchanged: it takes
the label (X-Version) and its kind (X-Version-Kind).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from jochwacht_sbom.core.exceptions import JochwachtError

PRODUCT_ENV = "JOCHWACHT_PRODUCT"
#: --release: a fixed release, sent as kind tag (X-Version, X-Version-Kind)
RELEASE_ENV = "JOCHWACHT_RELEASE"
#: --branch: a running state, sent as kind branch
BRANCH_ENV = "JOCHWACHT_BRANCH"
#: X-Commit: the commit the SBOM was built from (7 to 64 hex digits).
COMMIT_ENV = "JOCHWACHT_COMMIT"
KINDS = ("branch", "tag")

#: Not allowed in a product name: control and format characters (invisible ones
#: like U+200B or U+202E among them), line and paragraph separators, surrogates.
_NAME_FORBIDDEN = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs"})
#: Longest product name the API takes (X-Product, product_name_invalid).
_PRODUCT_NAME_MAX = 200
#: Longest label the API takes (X-Version, version_label_invalid); never shortened.
_RELEASE_LABEL_MAX = 100
#: The labels the service takes for no version at all (version_label_missing).
_NO_VERSION = frozenset({"unspecified", "noassertion", "none", "unknown", "n/a", "-"})
_COMMIT_FORM = re.compile(r"[0-9A-Fa-f]{7,64}")


class ApiError(JochwachtError):
    """The send or the status call failed; the message never holds the key."""


def check_product(product: str) -> str:
    """The product's name as it stands in the portal, or its id ``prd_…``, without
    blanks at the edges. It goes into the X-Product header as UTF-8 bytes, so a line
    break, a control or an invisible character is refused before any request."""
    name = product.strip(" \t")     # blanks only: a trailing line break is refused
    if any(unicodedata.category(c) in _NAME_FORBIDDEN for c in name):
        msg = ("The product name holds a line break, a control or an invisible character; "
               "copy the name from the portal again.")
        raise ApiError(msg)
    if len(name) > _PRODUCT_NAME_MAX:
        msg = (f"The product name is longer than {_PRODUCT_NAME_MAX} characters; "
               "copy the name from the portal again.")
        raise ApiError(msg)
    return name


def check_release(label: str, *, where: str = f"--release or {RELEASE_ENV}") -> str:
    """The label of the version without blanks at the edges, "" when none. It
    goes into the X-Version header as UTF-8 bytes; a line break, a control or an
    invisible character, more than 100 characters, or a path step ("." or "..")
    is refused before any request: the service would refuse it
    (version_label_invalid), and a label is never shortened. *where* names
    the option it came from."""
    name = label.strip(" \t")
    if any(unicodedata.category(c) in _NAME_FORBIDDEN for c in name):
        msg = ("The version label holds a line break, a control or an invisible "
               f"character; write it again in {where}.")
        raise ApiError(msg)
    if len(name) > _RELEASE_LABEL_MAX:
        msg = (f"The version label is longer than {_RELEASE_LABEL_MAX} characters "
               f"({len(name)}); it is never shortened. Choose a shorter one in {where}.")
        raise ApiError(msg)
    if name in (".", ".."):
        msg = f"The version label {name!r} is a path step; choose another in {where}."
        raise ApiError(msg)
    if name.casefold() in _NO_VERSION:
        msg = (f"The version label {name!r} says that no version is known; name the "
               f"version in {where}.")
        raise ApiError(msg)
    return name


def check_kind(kind: str) -> str:
    """branch or tag, "" when none named (the kind --release or --branch gives,
    or the one a saved answer names)."""
    name = kind.strip().lower()
    if name and name not in KINDS:
        msg = f"The version kind must be branch or tag (got {_clean(kind)[:20]!r})."
        raise ApiError(msg)
    return name


def check_commit(commit: str) -> str:
    """The commit hash (7 to 64 hex digits), "" when none."""
    name = commit.strip()
    if name and not _COMMIT_FORM.fullmatch(name):
        msg = (f"{COMMIT_ENV} / --commit must be a commit hash of 7 to 64 hex digits; "
               "nothing was sent.")
        raise ApiError(msg)
    return name.lower()


def _clean(text: object) -> str:
    """A server text for the terminal: control and invisible characters removed."""
    return "".join(c for c in str(text) if unicodedata.category(c) not in _NAME_FORBIDDEN)


@dataclass(frozen=True)
class UploadVersion:
    """What the upload says about the version (headers of ``uploadSbom``)."""

    label: str
    kind: str
    commit: str = ""
    built_at: str = ""


class SendVersion:
    """The version a run names: --release or --branch, never both."""

    #: why --send stops without a version
    NEITHER = ("--send needs the version you send, named by exactly one of: "
               f"--release <version> for a release (for example 3.3.3; {RELEASE_ENV}) "
               f"or --branch <name> for a running state that every upload replaces "
               f"(for example develop; {BRANCH_ENV}). Nothing was sent.")
    BOTH = ("--release and --branch name two versions at once; name exactly one: "
            f"--release for a release, --branch for a running state ({RELEASE_ENV} "
            f"and {BRANCH_ENV} count as the options). Nothing was sent.")

    @staticmethod
    def named(release: str, branch: str) -> tuple[str, str]:
        """(label, kind) of --release (tag) or --branch (branch); ("", "")
        for neither. Both at once is refused."""
        rel = check_release(release, where=f"--release or {RELEASE_ENV}")
        bra = check_release(branch, where=f"--branch or {BRANCH_ENV}")
        if rel and bra:
            raise ApiError(SendVersion.BOTH)
        if rel:
            return rel, "tag"
        if bra:
            return bra, "branch"
        return "", ""

    @staticmethod
    def for_send(release: str, branch: str) -> tuple[str, str]:
        """(label, kind) a send needs: exactly one of the two, else refused."""
        label, kind = SendVersion.named(release, branch)
        if not label:
            raise ApiError(SendVersion.NEITHER)
        return label, kind
