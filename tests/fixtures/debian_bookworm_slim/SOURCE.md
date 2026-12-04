debian:bookworm-slim (Docker Hub, image sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e,
created 2026-11-23), exported with `docker export`, files unchanged: var/lib/dpkg/status (88 installed
packages), usr/lib/os-release, etc/debian_version. In the image etc/os-release is a link to
../usr/lib/os-release; the tests make the links at run time (#370). Package metadata only.
