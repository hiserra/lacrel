# Changelog

All notable changes to lacrel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). A change to the bytes of a sealed
package (the golden fixtures) is a format change.

## [Unreleased]

### Added

- `lacrel collect --source agentgateway`: reads the agentgateway SQLite
  request log read-only, one tenant per store (`--tenant NAME` or
  `--untenanted`), and keeps metadata only.
- `lacrel package`: seals a store into a dated, hash-chained package with a
  manifest, a README for reviewers and an optional sigstore signature.
- Release workflow: a pushed `v*` tag builds, tests and publishes the
  package to PyPI through trusted publishing, with PEP 740 attestations.
