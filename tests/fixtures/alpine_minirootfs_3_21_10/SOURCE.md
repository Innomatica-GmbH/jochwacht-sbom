Alpine minirootfs 3.21.10 x86_64 (https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/,
alpine-minirootfs-3.21.10-x86_64.tar.gz, sha256 d225c786541b5ae5ba006ef541701d9ecc7e732bd16317c08adfb93212345efa
as in latest-releases.yaml), files unchanged: lib/apk/db/installed (15 packages), usr/lib/os-release,
etc/alpine-release. In the image etc/os-release is a link to ../usr/lib/os-release; the tests make the
links at run time (#370). Package metadata only.
