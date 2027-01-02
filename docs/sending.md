# Sending it to your Jochwacht subscription

With a subscription, `--send` sends the SBOM written here to Jochwacht
(`POST /v1/sbom-uploads` of the REST API v1), and `jochwacht-sbom status`
reads the light of that upload.

`--send` always needs the version you send, named by exactly one of:

- `--release <version>`: a release, a fixed version (for example `3.3.3`).
  A new release is checked in full; sending the same release again replaces
  its SBOM.
- `--branch <name>`: a running state by its branch (for example `develop` or
  `bugfix/test123`). Every upload of that branch replaces the one before.

Both at once, or neither, stops the run before anything is read: nothing is
sent. The version is never taken from what is scanned, not even from a git
tag on the commit.

By hand, a release:

```bash
export JOCHWACHT_API_KEY=…            # create the key in the portal; never on the command line
export JOCHWACHT_PRODUCT=prd_…        # your product in the portal (its id or its name)
jochwacht-sbom . --send --release 3.3.3      # shows what goes up and asks
```

By hand, the state of `develop`:

```bash
jochwacht-sbom . --send --branch develop
```

In CI, the pipeline names the version in `JOCHWACHT_RELEASE` or
`JOCHWACHT_BRANCH`. A tagged commit runs two pipelines, and they are two
versions: the tag pipeline sends the release, the branch pipeline the state
of its branch. In GitLab CI, for example:

```bash
# the key and the product come from the pipeline's secrets and variables
if [ -n "$CI_COMMIT_TAG" ]; then
  export JOCHWACHT_RELEASE="$CI_COMMIT_TAG"           # tag pipeline: v3.3.3
else
  export JOCHWACHT_BRANCH="$CI_COMMIT_BRANCH"         # branch pipeline: main, develop, …
fi
jochwacht-sbom . --send --yes          # writes sbom.cdx.json and sends it
jochwacht-sbom status --wait 600       # 0 the light, 1 a release that must not be released, 2 error, 3 not read in
```

In GitHub Actions the same with `github.ref_type` (`tag` or `branch`) and
`github.ref_name`. `JOCHWACHT_COMMIT` and `JOCHWACHT_PURPOSE` are read too.

Without `--yes`, `--send` shows what goes up and asks. Without a terminal
there is nobody to ask: nothing is sent, and the run ends with exit 2. In CI,
give `--yes`.

**What goes up.** `--send` uploads the full bill, with every field it holds:
every component with name, version and purl, and licence, CPE and
manufacturer where your build or lockfile states them; and from a Yocto or
Buildroot build directory the delivered files (their names or paths inside the image,
with SHA-512), the image files, patches by type, the creator the build
proves. It is written first to `.jochwacht/sent.cdx.json`, exactly as sent,
so you can open it before saying yes. `--dry-run` prints the same bytes and
sends nothing (only `serialNumber` and `timestamp` are new on every run);
`--output FILE` writes them to a file, for example for the portal's upload
form. Two things never go up: the text of a
patch stays on your machine (the upload names each patch by its SHA-256 and
size; it can be your own source code, and TR-03183 does not ask for it), and
the name of the scanned folder (the product name is the one your build
states, else `--product`, else `product`). No absolute path, host name or
user name is in it.

- The key comes from `JOCHWACHT_API_KEY`, the address from `JOCHWACHT_API_URL`
  (default `https://api.jochwacht.dev`). Only https, no redirect is followed,
  the key is never printed or saved.
- When the service is busy (`503`) or the key's call limit is reached (`429`),
  `--send` sends the same SBOM again after Retry-After (else 30 or 60 s) plus a
  little chance. The last try starts at most five minutes after the first; each
  wait is one line in the log. Nothing counts twice. A connection
  closed before the answer counts as `503`. Every other refusal and a service
  that cannot be reached end at once with exit 1. If another run sends a newer SBOM
  of the same branch meanwhile, the older one is in force afterwards, until the
  next upload: let only one run per branch send at a time.
- `--send` needs the product: `--product` or `JOCHWACHT_PRODUCT`, its id
  `prd_…` or its name as in the portal. The product must exist in the portal;
  the upload never creates one (an unknown product is `404 not_found`).
- `--send` needs exactly one of `--release` (`JOCHWACHT_RELEASE`) and
  `--branch` (`JOCHWACHT_BRANCH`), at most 100 characters; a longer one is
  refused, never shortened. The upload names the version and its kind: a
  release is a `tag`, a branch a `branch` (the API's `X-Version-Kind`). The
  commit goes along as `X-Commit`: `--commit` or `JOCHWACHT_COMMIT`, else the
  commit of the scanned folder's `.git` (with several repositories only
  `--commit` or `JOCHWACHT_COMMIT`).
- Without `--send`, the run shows the version the scanned content states, when
  there is one: the one git tag exactly on the current commit, else the product
  version a Buildroot or Yocto build states when it is yours and not the tool's
  default (Buildroot's own version, Yocto's PV "1.0"). It labels the local bill
  and is never the version of a send. With `--release` or `--branch` the local
  bill keeps the version the build states and carries the named one beside it;
  the upload carries the named one as the version. A new release is a new
  version; a branch is replaced by every upload; a release in the field that
  gets other content waits until a person confirms it in the portal (the run
  names the page and ends with exit 1). Over your package's
  uploads per product and day the SBOM counts all the same, and its TR-03183
  check waits; the output says so.
- Whether an upload is a new version is decided by the components alone
  (name, version, purl, CPE). A new build with the same components but other
  bytes (timestamp, serialNumber, checksums of the delivered files, patch
  hashes) is not a new version but a new file state of the current version,
  and the answer is `unchanged`: no new run, no report, no alarm, and the
  upload does not count against the daily limit. From then on the newest file
  state is in force: it is the download and the evidence, and if your package
  includes the TR-03183 check and the release is fully checked, that check runs
  on it again. The newest 10 file states of each version are kept; a file state
  that was in force when a report went to the customer is always kept. The file
  in force, byte for byte, sent again adds no file state; only its receipt is
  recorded.
- An enrichment counts only for the file it was made from; when a new file
  state arrives, an enrichment of other bytes no longer counts, not even for an
  older build. A file sent again that was in force earlier is a new file state
  and in force again, and so is the enrichment made from it.
- The service takes an SBOM of up to 20 MB and 10 000 components. A file over
  20 MB is not sent; more components are refused by the service (`422
  sbom_too_many_components`).
- Accepted is not yet read in. The service answers the send with the upload
  `upl_…` and its state: `ingesting`, `ingested` or `ingest_failed`. The
  result (added, removed, unchanged, replaced, waiting for confirmation) comes
  from the upload's status (`status_href`), never from the first answer.
  `--send` asks it until the SBOM is read in, at most `--ingest-wait` seconds
  (default 300, a line on stderr once a minute). After that time the run ends
  with exit 0 and points to `jochwacht-sbom status`. If the service cannot
  read the SBOM in, the run ends with exit 3 and names the service's reason
  (`Ingest failed (<code>): …`); the SBOM in force stays monitored. An SBOM
  that replaces the one in force of an existing version is said in its own
  line ("Replaced: the SBOM in force of version 3.0.0-beta.4 (1187 removed,
  98 added)"). A service from before this contract answers with the result
  at once, and the run reads it as before.
- The answer of the send is kept in `.jochwacht/last-upload.json` (without the
  key). It names the light of THIS upload (`light_href`), so two pipelines on
  one branch never read each other's light. `status` must run in the same
  directory, or get `--status-href`; without a saved answer, `--product prd_…`
  with `--release` or `--branch` asks the light of that version (by default
  for a release whether it may be released, for a branch the build light).
- `status` first asks the state of the saved upload until it is read in
  and prints its result on stderr, then the light. It prints the ready line
  of the light and asks again while the upload is still read in (`503
  upload_ingesting`) or the version is still compared (`503 light_pending`) or the key's call limit is
  reached (`429`), after Retry-After, until `--wait` seconds are over. While
  it waits it says so on stderr once a minute ("waiting: light_pending (1300
  components), 2 of 15 min"); stdout keeps only the ready line. Exit 0:
  the light, green to red — with `--purpose build` it never refuses. Exit 1:
  `--purpose release` and the version must not be released (`422
  release_blocked`: fix before release, or a licence your rule forbids).
  Exit 2: an error, a later upload of the version replaced this one, a
  change that waits for confirmation in the portal, or still read in
  ("Not yet ingested: …") or compared when `--wait` is over. Exit 3: the
  service could not read the upload in (`ingest_failed`, with its reason). Without `--purpose`, a tag is asked with
  `release` and a branch with `build`.
- You can send your own SBOM with `curl` instead; the setup page in the portal
  shows the two lines.

The old `--email`, `--voucher` and `--code` belonged to the free report, which
is no longer offered; with `--send` they end with a message.
