# Contributing

Thanks for helping. A few rules keep the evidence format trustworthy.

- **Test first.** Every behaviour change lands with a test that failed before it.
- **Golden fixtures pin the format.** If `tests/test_store_package.py::test_golden`
  fails, you changed the bytes of a package. That is a format change: say so in
  the pull request, and update [`docs/spec.md`](docs/spec.md) in the same pull
  request. Regenerate with `UPDATE_GOLDEN=1 pytest tests/test_store_package.py::test_golden`
  only when the change is intended.
- **Fictional data only.** No real personal data or PHI in code, fixtures,
  issues, or pull requests.
- **Dependencies.** Default runtime dependencies are limited to `click`,
  `pydantic`, and `rfc8785`, with `sigstore` as an optional extra
  (`lacrel[sigstore]`). Keep cloud-vendor KMS SDKs out of the open-source CLI.
  Nothing AGPL, BSL, or PolyForm. Propose a new dependency in an issue first.
- **Sign-off.** Commits carry a `Signed-off-by:` line (`git commit -s`), the
  Developer Certificate of Origin.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[test]'
.venv/bin/pytest
```

`tests/fixtures/agentgateway/request_logs.jsonl` holds six `request_logs` rows
captured from a live agentgateway v1.7.0 run with fictional keys and tenants.
`schema.sql` beside it is that version's table definition; the tests build a
throwaway SQLite database from both, so no binary database is committed.

## Releases

Releases are built and published only by `.github/workflows/release.yml`,
from a pushed `v*` tag, through PyPI trusted publishing. Never build or upload
a release from a working folder.

1. Set the version in `src/lacrel/__init__.py` (the only place it lives).
2. In `CHANGELOG.md`, list the changes under `## [<version>] - <date>` and
   add the version's compare link at the bottom of the file.
3. Tag `v<version>` on `main` and push the tag.

The same workflow builds and tests the package on every pull request (the
required `build` check), so the build that publishes is one every pull request
already ran. On a tag it also stops unless the tagged commit is on `main` and
the tag equals `v` plus the built version. It then uploads to TestPyPI
(environment `testpypi`) as a rehearsal, and only if that works, to PyPI from
the protected environment `pypi`, which waits for a reviewer. The publish
action adds PEP 740 sigstore attestations under the workflow's identity. The
trusted publishers on PyPI and TestPyPI name this repo, `release.yml` and
`pypi` or `testpypi`: renaming any of them breaks publishing.

The golden tests pin the tool version, so a version bump alone never changes
`tests/golden/`.

lacrel is a command-line tool, not a library: its Python modules are not a
public API, so the package ships no `py.typed` marker.
