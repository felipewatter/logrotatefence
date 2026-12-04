# Releasing

1. Review changes, update version in __init__.py and pyproject.toml, CHANGELOG and release notes.
2. Run unit tests, build and smoke checks; push reviewed main commit.
3. Verify CI succeeds on that exact commit before tagging. Protect main and tags using repository settings as appropriate.
4. Create a new tag `v1.0.0` (or new version) on the tested commit; push tag from authorized Git client. Never move existing release tags.
5. Tag workflow repeats 12-job tests, verifies version, builds artifacts and checks SHA-256 before creating release. Publishing job alone gets contents write. No overwriting existing releases/assets; no PyPI publication.
6. Verify actual release, tag target and assets. GitHub App permissions may require first-release publishing via an explicitly approved CI step or local authenticated CLI. A successful local test does not prove remote CI success.

For the maintainer-approved initial release only, the CI workflow also creates v1.0.0 after all 12 test jobs pass on the first full-source main push. The condition is bound to the initialization commit. Subsequent releases use the tag workflow.
