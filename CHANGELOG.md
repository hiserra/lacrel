# Changelog

All notable changes to lacrel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). A change to the bytes of a sealed
package (the golden fixtures) is a format change.

## [Unreleased]

## [0.1.0a8] - 2026-12-23

### Added

- `lacrel-verify` checks `signature.json` and `notary-receipt.json` offline:
  the RFC 3161 token against `--tsa-root`, every `EC_SIGN_P384_SHA384` and
  `PQ_SIGN_ML_DSA_87` signature against the key list from `--signing-keys`
  or `--notary-keys` at the token's time, that no algorithm with a valid key
  was left out, and the payload's `purpose`, `manifest_sha256` and
  `package`. `--require-notary-receipt` fails a package without a receipt,
  and `--require-signature` now also accepts `signature.json`.
  `docs/spec.md` defines the key list file (`{"keys": [...]}`).
- The ML-DSA-87 check is not yet confirmed against a real Google Cloud KMS
  signature: `verify/testdata/kms/` holds that test, which skips until the
  first signer key exists. It is tested against Go's own ML-DSA signer.

## [0.1.0a7] - 2026-12-23

### Added

- The first GitHub Release with files: `lacrel-verify` for Linux, macOS and
  Windows, the `lacrel` wheel and sdist, `SHA256SUMS`, and a Sigstore bundle
  per file. What `lacrel-verify` checks is listed under 0.1.0a6; README.md,
  "Verify a package", shows how to check a download.

### Release workflow

- The GitHub Release is built as a draft, filled with every file, then
  published. The repository has immutable releases on, and 0.1.0a6's release
  was published before its first upload, so it has no files (PyPI has the
  0.1.0a6 wheel and sdist). Alpha, beta and rc versions are now marked as
  pre-releases. Release runs for the same tag no longer overlap, and a
  re-run passes when the published release already holds every file.

## [0.1.0a6] - 2026-12-23

### Added

- `lacrel-verify`, a static Go binary (`verify/`) that checks a sealed
  package offline: every manifest hash, nothing added, the hash chain, the
  manifest totals, every `raw_ref`, and `signature.bundle` against
  `--identity` and `--issuer` (embedded Sigstore public-good root, or
  `--trusted-root`). Exit 0 clean, 1 a check failed, 2 unreadable.
  `signature.json`, `notary-receipt.json` and `witness_required` fail closed
  until a later release checks them.
- `tests/tamper/`: broken copies of a golden package, with the exit code and
  reason every verifier must report (`tests/tamper/cases.json`).
- Each release gets a GitHub Release with `lacrel-verify` for Linux, macOS
  and Windows, the `lacrel` wheel and sdist (the same files as on PyPI),
  `SHA256SUMS`, and a Sigstore bundle per file.

### Fixed

- `package` and `map` rejected a bad `--name`, except one that ended in a
  newline (`$` matched before it). The name now has to match in full.

### Spec

- `docs/spec.md` decides how `lacrel-verify` will check `signature.json` and
  `notary-receipt.json`: pure ML-DSA-87 with an empty context via Go's
  standard library `crypto/mldsa`, ECDSA P-384 via `crypto/ecdsa`, PEM
  `PUBLIC KEY` key lists, and RFC 3161 tokens via
  `sigstore/timestamp-authority`, already part of `sigstore-go`. No new
  code enters the binary. The empty context is to be confirmed with a
  signature from the first signer key.

### Release workflow

- Re-running the `tag` job after it created the tag but failed to start the
  release run now starts the run again, in place of reporting "already
  exists" and releasing nothing. A tag on another commit is still left
  alone.
- On a tag, `build` checks that `CHANGELOG.md` has a section for the version
  and runs the `lacrel-verify` tests and `govulncheck` before anything is
  published. A missing section or a failing Go check now stops the release
  before PyPI. A failure in the GitHub Release step, which runs after PyPI,
  is retried with "Re-run failed jobs".

## [0.1.0a5] - 2026-12-20

### Changed

- **Package format:** `manifest.json` again leaves out a top-folder
  `signature.json` and `notary-receipt.json`, so a signer or witness can add
  a detached signature or receipt after sealing without changing the
  package. The same names in a subfolder are still hashed. `README.txt`
  skips them in its "nothing added" check and has a new step 4 that says
  they are not covered by the package's own checks and whose keys check
  each one. Step 3 of a package sealed without Sigstore now says no Sigstore
  signature was added at sealing, in place of "this package is unsigned".
  Regenerated
  `tests/golden/`. These two slots were reserved in 0.1.0a3 development and
  removed before release.

### Release workflow

- Merging a version bump to `main` now releases it: the `tag` job in
  `release.yml` tags the merge commit `v<version>` and starts the release run
  on that tag. TestPyPI, the `pypi` reviewer and the tag checks are
  unchanged. Merges that leave the version unchanged release nothing.

### Documentation

- `docs/spec.md` is the public format spec (package layout, signature
  files, verifier rules), and `docs/plans/` holds the milestone plans.
- The detached `signature.json` / `notary-receipt.json` envelope carries a
  `signatures` array (hybrid signing, for example P-384 plus ML-DSA-87);
  the verifier needs a valid signature for every algorithm that has a key
  valid at the timestamp's time in the key list.
- `lacrel-verify` takes `--signing-keys` and `--notary-keys` separately.
  When the witness also issues `signature.json` from the same key list,
  pass that file to both; never pass the package author's own key list as
  `--notary-keys`, or a receipt no longer shows independent witnessing. The bytes the timestamp covers and the `purpose` field are
  confirmed; only the Go ML-DSA-87 library is still open.

## [0.1.0a4] - 2026-12-13

### Added

- `lacrel map STORE --mappings DIR --name NAME --data-class TEXT` prints the
  control index a package would hold (`index.md`, or `index.json` with
  `--json`) and writes nothing.
- `package --mappings DIR` seals `index.md` and `index.json` in the package,
  inside `manifest.json`. The index lists every control with the events
  that are evidence for it (0 when none matched), every run, the refused
  and escalated calls, and the events no rule matched.
- Starter control mappings in `examples/mappings/` (SOC 2, HIPAA, NIST AI
  RMF, Texas TRAIGA), all marked illustrative.

### Fixed

- A store whose `partition.json` is not a JSON object, or whose
  `events.jsonl` repeats an event, is now a one-line store error.
- Error messages show control characters (for example in a file name) as
  U+FFFD, so they cannot drive the terminal.

### Changed

- **Mapping files are TOML** (`*.toml`), read with Python's built-in
  `tomllib`, so no new dependency. A rule matches events by `source`,
  `action`, `verdict`, or `target`. A mappings folder that still holds
  `*.yaml` files is an error, as is any unknown key or value, and two files
  for the same framework. Packages without `--mappings` keep the 0.1.0a3
  format.

## [0.1.0a3] - 2026-12-09

### Changed

- Move `sigstore` from default runtime dependencies to the optional extra
  `lacrel[sigstore]`, leaving default installs at three dependencies (`click`,
  `pydantic`, `rfc8785`) and clarifying that public Rekor signing is for
  non-confidential artifacts only.

### Fixed

- **Package format:** the `README.txt` check that no file was added skipped
  any file named `manifest.json` or `signature.bundle` in any folder, so a
  file added as, for example, `raw/signature.bundle` passed. It now skips
  those names only in the top folder. Packages from 0.1.0a2 and earlier carry
  the old check; for those, use `! -path ./manifest.json ! -path ./signature.bundle`
  in place of the `-name` tests.

## [0.1.0a2] - 2026-12-06

### Changed

- `collect` remembers the newest call it collected (`cursor.json` in the
  store, never packaged) and next time reads only calls that completed
  after one hour before it. Before, every run parsed the whole gateway log
  once per tenant and held the tenant's full history in memory. Delete
  `cursor.json` to read the whole log again.

### Fixed

- `collect` refuses a store that another `collect` is writing, so two
  runs can no longer drop each other's events or mix tenants in one
  store. Not on Windows, which has no file lock for this.

### Security

- `collect` scrubs `lacrel.run_id` and `lacrel.request_id`, which come
  from client headers, and keeps only the `lacrel.*` fields the example
  gateway config adds. In 0.1.0a1, caller text in them reached packages
  unscrubbed.

## [0.1.0a1] - 2026-12-06

First pre-release.

### Added

- `lacrel collect --source agentgateway`: reads the agentgateway SQLite
  request log read-only, one tenant per store (`--tenant NAME` or
  `--untenanted`), and keeps metadata only.
- `lacrel package`: seals a store into a dated, hash-chained package with a
  manifest, a README for reviewers and an optional sigstore signature.
- Release workflow: every pull request builds and tests the package; a
  pushed `v*` tag on `main` publishes it to TestPyPI, then to PyPI, through
  trusted publishing with PEP 740 attestations.

[0.1.0a8]: https://github.com/hiserra/lacrel/compare/v0.1.0a7...v0.1.0a8
[0.1.0a7]: https://github.com/hiserra/lacrel/compare/v0.1.0a6...v0.1.0a7
[0.1.0a6]: https://github.com/hiserra/lacrel/compare/v0.1.0a5...v0.1.0a6
[0.1.0a5]: https://github.com/hiserra/lacrel/compare/v0.1.0a4...v0.1.0a5
[0.1.0a4]: https://github.com/hiserra/lacrel/compare/v0.1.0a3...v0.1.0a4
[0.1.0a3]: https://github.com/hiserra/lacrel/compare/v0.1.0a2...v0.1.0a3
[0.1.0a2]: https://github.com/hiserra/lacrel/compare/v0.1.0a1...v0.1.0a2
[0.1.0a1]: https://github.com/hiserra/lacrel/releases/tag/v0.1.0a1
