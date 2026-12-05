Real files of pypa/pipenv 98a1886: `.gitmodules` and `LICENSE` (MIT),
unchanged. Its eight submodules are test material (tests/test_artifacts/git/*,
tests/pypi). #540: they stood as required in the bill, the one folder rule
was applied to the folder of `.gitmodules`, not to the submodule's path.
Without the git index the pinned commits are unknown; the paths are what
the test needs.
