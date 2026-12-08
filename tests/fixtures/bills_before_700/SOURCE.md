The bills jochwacht-sbom wrote on main 1bf0efc (08.12.2026), before #700,
for three real projects without a build folder: the fixtures
curaengine_2dcc3ec, polly_4384160 and assimp_013cf2c, each scanned as a
folder named `p` (`jochwacht-sbom p --sbom out.json`). Unchanged but for
the two fields every run sets anew: `serialNumber` and `timestamp`, here
zeroed. #700 promises that without a build folder the bill stays
byte-identical; tests/test_build_folder_700.py compares against these.
