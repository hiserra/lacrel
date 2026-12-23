# Sigstore test data

Copied unchanged from
[sigstore-go](https://github.com/sigstore/sigstore-go) v1.4.2,
`pkg/testing/data/`, under the Apache License 2.0:

- `othername.sigstore.json`: from `bundles/`, a hashedrekord bundle made
  with sigstore's scaffolding test instance. Identity `foo!oidc.local`,
  issuer `http://oidc.local:8080`, artifact SHA-256
  `bc103b4a84971ef6459b294a2b98568a2bfb72cded09d4acd1e16366a401f95b`.
- `scaffolding.json`: from `trusted-roots/`, the trusted root for that
  instance.

`bundle_test.go` uses them to check that a real bundle file loads and
verifies offline against a trusted root file.
