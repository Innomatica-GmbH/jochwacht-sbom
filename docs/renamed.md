# If you installed this tool under its earlier name

> **Renamed on 01.10.2026** — same tool, same code line, new name: the old one
> collided with a registered trademark. `pipx install jochwacht-sbom`. From
> 0.9.0 on, GPL-3.0-or-later; releases up to 0.8.6 stay MIT. Every release
> under the earlier names is withdrawn from PyPI.

Remove that installation and install this one — there is no forwarding
command and no alias package, so the move is a clean swap rather than a
layer:

```bash
pipx uninstall <the old package>   # whichever name you installed
pipx install jochwacht-sbom
```

One thing does carry over, because it is about a file you already have: a
bill written by **any** earlier release is still recognised as yours, so it
is overwritten in place instead of being refused as somebody else's evidence.
The module path (`jochwacht_sbom`), the exception class and the `JOCHWACHT_*`
environment variables all use the current name.
