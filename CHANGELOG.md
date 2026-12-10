# Changelog

All notable changes to lacrel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). A change to the bytes of a sealed
package (the golden fixtures) is a format change.

## [0.1.0a3] - 2026-12-09

### Changed

- **Package format (pre-0.1.0):** Reserve detached `signature.json` and
  `notary-receipt.json` alongside `signature.bundle` outside `manifest.json`
  and make unsigned `README.txt` verification steps signer-agnostic so
  post-seal KMS/HSM signing or external Notary witnessing never invalidates
  `manifest.json`. Regenerated `tests/golden/` fixtures.
- Move `sigstore` from default runtime dependencies to the optional extra
  `lacrel[sigstore]`, leaving default installs at three dependencies (`click`,
  `pydantic`, `rfc8785`) and clarifying that public Rekor signing is for
  non-confidential artifacts only.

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

[0.1.0a3]: https://github.com/hiserra/lacrel/compare/v0.1.0a2...v0.1.0a3
[0.1.0a2]: https://github.com/hiserra/lacrel/compare/v0.1.0a1...v0.1.0a2
[0.1.0a1]: https://github.com/hiserra/lacrel/releases/tag/v0.1.0a1
