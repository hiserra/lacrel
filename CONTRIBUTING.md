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

`lacrel-verify` is a Go module in `verify/` (Go 1.27.5 or later):

```bash
cd verify
go vet ./... && go test ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

CI runs the same four commands. The two tools are built from source, because
the prebuilt golangci-lint binaries are built with an older Go than this
module targets. Bump their versions in `ci.yml`, `release.yml` and here
together. If govulncheck reports a standard-library vulnerability, raise the
`go` line in `verify/go.mod` to the Go release that fixes it (CI and release
builds use exactly that version), and the version in this file and
`README.md` with it.

Its tests run against the same fixtures as the Python tests: every package in
`tests/golden/` must pass, and every case in `tests/tamper/` must fail with the
exit code and reason in `tests/tamper/cases.json`. After a format change,
regenerate the golden packages, then the tamper set with
`.venv/bin/python tests/make_tamper.py`, and commit both.

`verify/trusted_root.json` is the Sigstore public-good trusted root built into
the binary. Refresh it from the Sigstore TUF repository with
`cd verify && go run ./internal/refreshroot` when Sigstore rotates keys.
Go dependencies are limited to `sigstore-go`, the standard library, and
`github.com/sigstore/timestamp-authority/v2` for RFC 3161 tokens
(`docs/spec.md`, Global constraints). Tests may also use
`github.com/digitorus/timestamp`, the token library `timestamp-authority/v2`
is built on, to mint test tokens. `lacrel-verify`'s own code does not import
it; it reaches the binary only through `timestamp-authority/v2`.

## Releases

Releases are built and published only by `.github/workflows/release.yml`,
from a `v*` tag, through PyPI trusted publishing. Never build or upload a
release from a working folder.

1. In a pull request, set the version in `src/lacrel/__init__.py` (the only
   place it lives).
2. In the same pull request, list the changes in `CHANGELOG.md` under
   `## [<version>] - <date>` and add the version's compare link at the
   bottom of the file.
3. Merge it. On `main`, the workflow's `tag` job sees that `v<version>` does
   not exist yet, tags the merge commit and starts the release run on that
   tag.
4. Approve the `pypi` deployment when TestPyPI has passed.

A merge that leaves the version unchanged finds the tag already there and
releases nothing. If the `tag` job created the tag but failed to start the
release run, re-run the job: it finds its tag on the same commit and starts
the run again. Pushing a `v*` tag by hand still works the same way.

The same workflow builds and tests the package on every pull request (the
required `build` check), so the build that publishes is one every pull request
already ran. On a tag it also stops unless the tagged commit is on `main` and
the tag equals `v` plus the built version. It then uploads to TestPyPI
(environment `testpypi`) as a rehearsal, and only if that works, to PyPI from
the protected environment `pypi`, which waits for a reviewer. The publish
action adds PEP 740 sigstore attestations under the workflow's identity. The
trusted publishers on PyPI and TestPyPI name this repo, `release.yml` and
`pypi` or `testpypi`: renaming any of them breaks publishing. After PyPI, the
`github-release` job builds `lacrel-verify` for every target, adds the
wheel and sdist PyPI got, signs each file and `SHA256SUMS` with Sigstore
under the workflow identity, and attaches them to a GitHub Release whose
notes are the version's `CHANGELOG.md` section. A version bump must therefore rename
`## [Unreleased]` to `## [<version>]`: on a tag, `build` fails before
anything is published if that section is missing or the Go tests fail. If
`github-release` fails after PyPI, use "Re-run failed jobs": it keeps the
successful publish and retries only the GitHub Release. Immutable releases are
on, so a published GitHub Release can never gain or change files: the job
builds the release as a draft, uploads every file, and publishes it last. A
re-run reuses a leftover draft. A release that is already published cannot be
repaired; ship the next version instead.

If `publish` stays "queued" for more than a few minutes and the run page has
no "Review deployments" button, GitHub did not create the approval request
(this happened once, on 0.1.0a7). Cancel the run, then use "Re-run failed
jobs": finished jobs and their files are kept, and the re-run asks for the
`pypi` approval again. Nothing has reached PyPI at that point, so the re-run
cannot upload twice.

The golden tests pin the tool version, so a version bump alone never changes
`tests/golden/`.

lacrel is a command-line tool, not a library: its Python modules are not a
public API, so the package ships no `py.typed` marker.
