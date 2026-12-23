# lacrel M3 part 2: `lacrel-verify` detached signatures — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `lacrel-verify` checks `signature.json` and `notary-receipt.json`
offline against a key list and a TSA root, with the flags `--signing-keys`,
`--notary-keys`, `--tsa-root` and `--require-notary-receipt`, so a package
signed by Hiserra Notary (or any signer that follows the spec) verifies
without a network, account or Python.

**Architecture:** Three new files in the existing `verify/` module, split by
job: `keys.go` (key list, public keys, signature checks), `tsa.go` (TSA root,
RFC 3161 token), `detached.go` (envelope, canonical bytes, the ordered
checks for one detached file). `main.go` gains the flags and calls
`checkDetached` for each file that is present. Tests mint their own P-384
and ML-DSA-87 keys and a test TSA in-process; nothing is committed except an
empty placeholder for a real Cloud KMS ML-DSA signature.
`witness_required` keeps failing closed (a later plan).

**Tech Stack:** Go 1.27.5, `crypto/mldsa`, `crypto/ecdsa`, `crypto/x509`,
`encoding/json/v2`, `github.com/sigstore/timestamp-authority/v2` v2.2.2
(`pkg/verification`, `pkg/signer` in tests), `github.com/digitorus/timestamp`
(tests only, to mint tokens).

**Spec:** [`docs/spec.md`](../spec.md): Integrity model (Signatures,
Signature algorithms), Verify implementation (Go), Global constraints.
Contract source for the key list and the timestamp bytes: TheFactory record
`hiserra/lacrel/package-signing` (updated 2026-12-20).

## Global Constraints

- "`verify`: Go, one static binary, no network at verify time." `CGO_ENABLED=0`.
- Go dependencies: "`sigstore-go`, the standard library, and `github.com/sigstore/timestamp-authority/v2` for RFC 3161 tokens". Task 2 adds `github.com/digitorus/timestamp` for tests only, with a spec line.
- "Every entry in `signatures` must verify." "An unknown `algorithm` fails."
- "the envelope must also carry a valid signature for every algorithm that has a key valid at the token's time in the signer's published key list."
- Timestamp bytes: SHA-256 of "that file's envelope without the `tsa_token_b64` field, canonicalized with RFC 8785" (TheFactory record). "a token with any other imprint fails."
- Payload: `manifest_sha256` (lowercase hex SHA-256 of the `manifest.json` bytes), `package` (equal to `manifest.json` `package`), `purpose`: `"package-signature"` in `signature.json`, `"notary-receipt"` in `notary-receipt.json`. "Other payload fields belong to the signer."
- Check order, from the spec: token chain against `--tsa-root`; `messageImprint`; every `key_id` valid and not revoked at the token's time; each `signature_b64` over `payload_b64`; one signature per algorithm with a valid key; payload `purpose`, `manifest_sha256`, `package`.
- `PQ_SIGN_ML_DSA_87`: pure ML-DSA-87, empty context, `crypto/mldsa`; HashML-DSA not accepted. `EC_SIGN_P384_SHA384`: ECDSA P-384 over SHA-384, ASN.1 DER, `crypto/ecdsa`. `public_key_pem`: PEM `PUBLIC KEY`, `x509.ParsePKIXPublicKey`.
- "a `signature.json` is checked only against `--signing-keys`, a receipt only against `--notary-keys`". "A present file whose input is missing fails (exit 1)."
- "`--require-signature` fails (exit 1) unless `signature.bundle` or `signature.json` is present and valid; `--require-notary-receipt` fails unless `notary-receipt.json` is."
- "Never load a trusted root or key from inside the package."
- Exit 0 clean, 1 a check failed, 2 the verifier could not start. One FAIL line naming the file and the check; first failure only.
- Commits signed off and signed (`-s -S`), lacrel commit email.

## Decisions this plan makes (spec is silent)

- **Key list file** (spec gets these lines in Task 1): a JSON object
  `{"keys": [{"kid", "algorithm", "public_key_pem", "valid_from", "valid_until", "revoked_at"}]}`.
  Times are RFC 3339. `valid_from` is required; `valid_until` and
  `revoked_at` may be `null` or absent. A key is valid at `t` when
  `valid_from <= t`, `t < valid_until` (if set) and `t < revoked_at` (if
  set): a token stamped at or after `revoked_at` is rejected (TheFactory
  record). Unknown members, duplicate `kid`, an algorithm other than the two
  above, or a PEM that is not one `PUBLIC KEY` of the right type make the
  list unreadable: **exit 2**, like an unreadable `--trusted-root`. So does a
  key list or TSA root inside the package.
- **Inputs load only when needed**, as `--trusted-root` does: `--signing-keys`
  only when `signature.json` is present, `--tsa-root` only when either
  detached file is.
- **Envelope parsing is strict**: unknown members, a duplicate key, a missing
  or empty field, `spec` other than `lacrel-signature-v1`, or an empty
  `signatures` array fail (exit 1). The file is read with a 256 KiB cap.
  Because the envelope has a fixed shape of strings, its RFC 8785 form is
  written by a small encoder in `detached.go` (no canonicalizer dependency),
  checked against a vector from the Python `rfc8785` library.
- **Encodings:** `payload_b64` is base64url, padded or not. `signature_b64`
  and `tsa_token_b64` are standard base64, padded. Each signature is over the
  ASCII bytes of the `payload_b64` string as stored.
- **TSA root file** (`--tsa-root`): PEM certificates. Self-signed ones are
  roots, the rest intermediates. The token must carry the TSA certificate.
  Its imprint must use SHA-256 (the library also accepts SHA-384/512).
- **Output:** the OK line adds `signed by <kid> + <kid> at <time>` for
  `signature.json` and `witnessed by <kid> + <kid> at <time>` for
  `notary-receipt.json` (kids in envelope order, time as RFC 3339 UTC), after
  the existing `signed by <identity>` for `signature.bundle`, joined with `", "`.
- **`--require-signature`** with neither file: `FAIL --require-signature: no signature.bundle or signature.json`.
  `--require-notary-receipt` without the file: `FAIL --require-notary-receipt: no notary-receipt.json`.
- **Detached tamper cases are Go tests, not `tests/tamper/`.** Those cases
  need keys, a TSA and flags, which `cases.json` cannot carry, and Python has
  no ML-DSA or TSA code.
- **ML-DSA against Cloud KMS is unconfirmed** until a real signature exists.
  Task 5 adds `verify/testdata/kms/` with a test that skips while it is empty,
  and changes the spec sentence that asks for that confirmation first, so the
  feature can merge now and the CHANGELOG says what is not yet confirmed.

## Failure reasons (exact text, `<file>` is `signature.json` or `notary-receipt.json`)

| check | reason |
| --- | --- |
| input missing | `<file>: --signing-keys is required` / `--notary-keys is required` / `--tsa-root is required` |
| envelope | `<file>: not a lacrel-signature-v1 envelope: <detail>` |
| token | `<file>: tsa_token_b64: <library error>` (imprint mismatch is the library's `hashed messages don't match`) |
| token hash | `<file>: tsa_token_b64: imprint is not SHA-256` |
| unknown algorithm | `<file>: unknown algorithm <alg>` |
| key | `<file>: key_id <kid> is not in the key list` / `key_id <kid> is a <alg> key, entry says <alg>` / `key_id <kid> was not valid at <time>` |
| signature | `<file>: signature by <kid> does not verify` |
| downgrade | `<file>: no <alg> signature, but key <kid> was valid at <time>` |
| payload | `<file>: payload is not a JSON object` / `purpose "<got>" is not "<want>"` / `manifest_sha256 does not match manifest.json` / `package "<got>" does not match manifest.json` |

## Review Focus

1. A key whose window ended, or that was revoked, exactly at the token's time. Expected: rejected (`t < valid_until`, `t < revoked_at`). Test: `TestKeyValidAtBoundaries` (Task 1).
2. An envelope with only the P-384 entry while the list has a valid ML-DSA key (downgrade by deletion). Expected: exit 1, downgrade reason. Test: `TestDetachedDowngrade` (Task 4).
3. A `notary-receipt.json` copied to `signature.json` with the same keys passed to both options. Expected: exit 1, `purpose "notary-receipt" is not "package-signature"`. Test: `TestDetachedPurposeSwap` (Task 4).
4. A pretty-printed or CRLF envelope file. Expected: verifies, since the token covers the canonical form, not the file bytes. Test: `TestDetachedReformattedEnvelope` (Task 4).
5. `--signing-keys` or `--tsa-root` pointing inside the package. Expected: exit 2. Test: `TestDetachedInputsInsidePackage` (Task 4).

---

## File Structure

- Create `verify/keys.go`, `verify/keys_test.go`.
- Create `verify/tsa.go`, `verify/tsa_test.go` (holds the `testTSA` helper).
- Create `verify/detached.go`, `verify/detached_test.go`, `verify/fixture_test.go` (the `signedPackage` builder).
- Create `verify/testdata/kms/README.md`, `verify/kms_test.go`.
- Modify `verify/main.go` (flags, `checkSignatures`, summary), `verify/bundle_test.go` (`TestPartTwoInputsFailClosed` keeps only the witness case; the `--require-signature` reason changes), `verify/go.mod`, `verify/go.sum`.
- Modify `docs/spec.md`, `CONTRIBUTING.md`, `README.md`, `CHANGELOG.md`.

---

### Task 1: Key list and signature checks

**Files:** Create `verify/keys.go`, `verify/keys_test.go`. Modify `docs/spec.md`.

**Interfaces:**
- Produces:
  - `const algP384 = "EC_SIGN_P384_SHA384"`, `const algMLDSA87 = "PQ_SIGN_ML_DSA_87"`.
  - `type keyEntry struct { Kid, Algorithm, PublicKeyPEM string; ValidFrom time.Time; ValidUntil, RevokedAt *time.Time; pub any }` with JSON names `kid`, `algorithm`, `public_key_pem`, `valid_from`, `valid_until`, `revoked_at`.
  - `type keyList struct { keys []*keyEntry; byKid map[string]*keyEntry }`.
  - `func loadKeyList(flagName, path, pkgPath string) (*keyList, error)`: every error is `unreadable(flagName, ...)`; a path inside `pkgPath` (use `inside`) is `unreadable(flagName, "inside the package (a package cannot supply its own keys)")`.
  - `func parsePublicKey(algorithm, pemText string) (any, error)`: returns `*ecdsa.PublicKey` (curve P-384) or `*mldsa.PublicKey` (ML-DSA-87).
  - `func (k *keyEntry) validAt(t time.Time) bool`.
  - `func verifySignature(algorithm string, pub any, message, sig []byte) error`: P-384 is `ecdsa.VerifyASN1(pub, sha384(message), sig)`; ML-DSA-87 is `mldsa.Verify(pub, message, sig, &mldsa.Options{})`.

- [ ] **Step 1: Write the failing tests** in `verify/keys_test.go`. A test helper `newKey(t, alg) (crypto.Signer, string /*PEM*/)` generates a P-384 or ML-DSA-87 key (`mldsa.GenerateKey(mldsa.MLDSA87())`) and its `PUBLIC KEY` PEM (`x509.MarshalPKIXPublicKey`). A helper `writeKeyList(t, entries ...map[string]any) string` writes `{"keys": [...]}` to a temp file.
  - `TestVerifySignatureRoundTrip`: for each algorithm, sign `[]byte("eyJhIjoiYiJ9")` (P-384: `ecdsa.SignASN1` over its SHA-384; ML-DSA: `SignDeterministic(msg, &mldsa.Options{})`), parse the PEM with `parsePublicKey`, `verifySignature` returns nil; the same with one flipped message byte returns an error.
  - `TestMLDSAContextMustBeEmpty`: sign with `&mldsa.Options{Context: "lacrel"}`; `verifySignature` returns an error.
  - `TestParsePublicKeyRejectsWrongType`: a P-256 key under `algP384`, an ML-DSA-65 key under `algMLDSA87`, a P-384 key under `algMLDSA87`, a PEM block of type `CERTIFICATE`, two PEM blocks, and `""` all return errors.
  - `TestKeyValidAtBoundaries`: with `valid_from = T`, `valid_until = T+1h`: `validAt(T-1ns)` false, `validAt(T)` true, `validAt(T+1h-1ns)` true, `validAt(T+1h)` false. With `revoked_at = T+10m`: `validAt(T+10m-1ns)` true, `validAt(T+10m)` false. With `valid_until` and `revoked_at` null: `validAt(T+100y)` true.
  - `TestLoadKeyListUnreadable`: each of these gives a `*failure` with `code == 2` and `file == "--signing-keys"`: a missing file; `{"keys":[{…,"extra":1}]}`; `{"Keys":[]}`; two entries with the same `kid`; `algorithm` `"RSA_SIGN_PSS_2048_SHA256"`; a bad PEM; no `valid_from`; a duplicate JSON key; the list file placed inside a copied golden package.
  - `TestLoadKeyListOK`: one P-384 and one ML-DSA key load; `byKid` holds both, with `pub` set.
- [ ] **Step 2: Run** `cd verify && go test -run 'Signature|MLDSA|PublicKey|KeyValid|KeyList' ./...`. Expected: FAIL (undefined: `loadKeyList`, …).
- [ ] **Step 3: Implement** `verify/keys.go`. Decode with `json.Unmarshal(data, &v, json.RejectUnknownMembers(true))` (v2 rejects duplicate keys and matches names exactly by default, as `manifest.go` does). `ValidFrom.IsZero()` is unreadable (`valid_from missing`).
- [ ] **Step 4: Run** the Step 2 command, then `go vet ./... && go test ./...`. Expected: PASS.
- [ ] **Step 5: Spec.** In `docs/spec.md` (Integrity model, `signature.json` bullet, after "gives that list to the auditor."), add the key list format from "Decisions" above: the `{"keys": [...]}` object, RFC 3339 times, the validity rule with `t < revoked_at`, and that a list `lacrel-verify` cannot read is exit 2.
- [ ] **Step 6: Commit** `feat(verify): key lists and P-384 / ML-DSA-87 signature checks`.

### Task 2: TSA root and RFC 3161 token

**Files:** Create `verify/tsa.go`, `verify/tsa_test.go`. Modify `verify/go.mod`, `verify/go.sum`, `docs/spec.md`, `CONTRIBUTING.md`.

**Interfaces:**
- Produces:
  - `type tsaRoots struct { roots, intermediates []*x509.Certificate }`.
  - `func loadTSARoots(path, pkgPath string) (*tsaRoots, error)`: every error is `unreadable("--tsa-root", ...)`, including no certificate, a non-`CERTIFICATE` block, no self-signed root, and a path inside the package.
  - `func checkToken(token, artifact []byte, tr *tsaRoots) (time.Time, error)`: `verification.VerifyTimestampResponse(token, bytes.NewReader(artifact), verification.VerifyOpts{Roots: tr.roots, Intermediates: tr.intermediates})`, then the SHA-256 check; returns `ts.Time`. Errors are plain errors; `checkDetached` (Task 4) wraps them as `fail(name, "tsa_token_b64: "+err.Error())`.
  - Test helper (in `tsa_test.go`): `type testTSA struct{ signer crypto.Signer; chain []*x509.Certificate; rootsPEM string }`, `func newTestTSA(t) *testTSA` (ECDSA P-256 key, `signer.NewTimestampingCertWithChain`; `rootsPEM` holds the intermediate and the root), `func (a *testTSA) stamp(t, data []byte, at time.Time, h crypto.Hash) []byte`: a `timestamp.Timestamp{HashAlgorithm: h, HashedMessage: h(data), Time: at, Policy: tsx509.PolicyOID (`timestamp-authority/v2/pkg/x509`, the classical-key policy), AddTSACertificate: true, ...}` passed to `CreateResponseWithOpts(chain[0], signer, crypto.SHA256)`. `func (a *testTSA) rootsFile(t) string` writes `rootsPEM` to a temp file.

- [ ] **Step 1: Write the failing tests** in `verify/tsa_test.go`:
  - `TestCheckTokenOK`: `at := time.Now().UTC().Truncate(time.Second)`; `checkToken(stamp(data, at, SHA256), data, roots)` returns `at`.
  - `TestCheckTokenWrongData`: the same token checked against `data + "x"` returns an error containing `hashed messages don't match`.
  - `TestCheckTokenWrongRoot`: roots from a second `newTestTSA` return an error.
  - `TestCheckTokenNotSHA256`: a token made with `crypto.SHA384` returns an error containing `imprint is not SHA-256`.
  - `TestCheckTokenNoTSACertificate`: `AddTSACertificate: false` returns an error.
  - `TestCheckTokenGarbage`: `[]byte("not a token")` returns an error.
  - `TestLoadTSARootsUnreadable`: a missing file, an empty file, a PEM with only the intermediate, and a file inside a copied golden package each give `code == 2`, `file == "--tsa-root"`.
- [ ] **Step 2: Run** `go test -run 'Token|TSARoots' ./...`. Expected: FAIL (undefined: `checkToken`).
- [ ] **Step 3: Implement** `verify/tsa.go`. Run `go get github.com/sigstore/timestamp-authority/v2@v2.2.2 github.com/digitorus/timestamp@v0.0.0-20231217203849-220c5c2851b7 && go mod tidy` (the same versions already in `go.sum`; no new module enters the graph). Self-signed means `cert.CheckSignatureFrom(cert) == nil` and subject equals issuer.
- [ ] **Step 4: Run** the Step 2 command, then `go vet ./... && go test ./... && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...`. Expected: PASS, no vulnerabilities.
- [ ] **Step 5: Spec and CONTRIBUTING.** In `docs/spec.md` Global constraints, after the `timestamp-authority/v2` item, add: "Tests may also use `github.com/digitorus/timestamp`, the token library `timestamp-authority/v2` is built on, to mint test tokens; it is not imported by the binary." Make the same addition to the Go allowlist in `CONTRIBUTING.md`. In Verify implementation (Go), after `--tsa-root <tsa-ca-chain.pem>`, add the TSA root rule from "Decisions".
- [ ] **Step 6: Commit** `feat(verify): RFC 3161 token checks against --tsa-root`.

### Task 3: Envelope, canonical bytes and payload

**Files:** Create `verify/detached.go`, `verify/detached_test.go`.

**Interfaces:**
- Produces:
  - `type sigEntry struct { Algorithm string \`json:"algorithm"\`; KeyID string \`json:"key_id"\`; SignatureB64 string \`json:"signature_b64"\` }`.
  - `type envelope struct { Spec string \`json:"spec"\`; PayloadB64 string \`json:"payload_b64"\`; Signatures []sigEntry \`json:"signatures"\`; TSATokenB64 string \`json:"tsa_token_b64"\` }`.
  - `func parseEnvelope(data []byte) (*envelope, error)`: strict, as "Decisions" says; errors are plain (Task 4 adds the `not a lacrel-signature-v1 envelope:` prefix).
  - `func (e *envelope) canonicalWithoutToken() []byte`: RFC 8785 of `{"payload_b64", "signatures", "spec"}`. Keys in this fixed order (`payload_b64` < `signatures` < `spec`; entries `algorithm` < `key_id` < `signature_b64`), no whitespace. Strings escape only `"` → `\"`, `\` → `\\`, `\b \f \n \r \t`, and other bytes below 0x20 as `\u00xx` (lowercase hex). Every other character, including non-ASCII, `<`, `>`, `&`, U+2028 and 0x7F, is written as raw UTF-8.
  - `type payload struct { Purpose, ManifestSHA256, Package string }`; `func decodePayload(b64 string) (*payload, error)`: base64url, padded or not; a JSON object (v2, unknown members allowed, duplicate keys rejected); the three fields must be strings when present.

- [ ] **Step 1: Write the failing tests** in `verify/detached_test.go`:
  - `TestCanonicalMatchesRFC8785`: the envelope `{Spec: "lacrel-signature-v1", PayloadB64: "eyJhIjoiYiJ9", Signatures: []sigEntry{{"EC_SIGN_P384_SHA384", "k\u00e9y\"\\\u001f</>\u2028\u007f", "AAEC+/8="}}, TSATokenB64: "AA=="}` gives exactly these bytes (from Python `rfc8785.dumps`):
    `7b227061796c6f61645f623634223a2265794a68496a6f6959694a39222c227369676e617475726573223a5b7b22616c676f726974686d223a2245435f5349474e5f503338345f534841333834222c226b65795f6964223a226bc3a9795c225c5c5c75303031663c2f3ee280a87f222c227369676e61747572655f623634223a22414145432b2f383d227d5d2c2273706563223a226c616372656c2d7369676e61747572652d7631227d`
    (compare with `hex.DecodeString`). Also: `\b`, `\f`, `\n`, `\r`, `\t` in a `key_id` come out as those two-character escapes, and `\u0001` as `\u0001`.
  - `TestParseEnvelopeRejects`: each returns an error: `{}`; an unknown member `"extra"`; `"Spec"` instead of `"spec"`; a duplicate `"spec"`; `spec` `"lacrel-signature-v2"`; `"signatures": []`; an entry missing `key_id`; `payload_b64` `""`; `tsa_token_b64` missing; `[]`; `{` .
  - `TestParseEnvelopeAcceptsWhitespace`: the same valid envelope pretty-printed with `\r\n` line endings parses, and gives the same `canonicalWithoutToken()` as the compact one.
  - `TestDecodePayload`: `{"purpose":"package-signature","manifest_sha256":"ab","package":"p","witnessed_at":"x"}` encoded with `base64.URLEncoding` and with `base64.RawURLEncoding` both decode to the three fields. Errors: standard base64 with `+` or `/` (not url-safe), `[]`, `{"purpose":1}`, and a duplicate `"purpose"`.
- [ ] **Step 2: Run** `go test -run 'Canonical|Envelope|DecodePayload' ./...`. Expected: FAIL (undefined: `parseEnvelope`).
- [ ] **Step 3: Implement** these in `verify/detached.go`.
- [ ] **Step 4: Run** the Step 2 command, then `go vet ./... && go test ./...`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(verify): lacrel-signature-v1 envelope and its RFC 8785 form`.

### Task 4: Check detached files and wire the flags

**Files:** Modify `verify/detached.go`, `verify/main.go`, `verify/bundle_test.go`. Create `verify/fixture_test.go`; add tests to `verify/detached_test.go`.

**Interfaces:**
- Consumes: Tasks 1–3, plus `fail`, `unreadable`, `inside`, `manifest` from part 1.
- Produces:
  - `options` gains `signingKeys, notaryKeys, tsaRoot string; requireNotaryReceipt bool`; flags `--signing-keys file`, `--notary-keys file`, `--tsa-root file`, `--require-notary-receipt`. `--require-signature` help becomes "fail unless signature.bundle or signature.json is present and valid".
  - `func checkDetached(r *os.Root, name, purpose string, keys *keyList, tsa *tsaRoots, m *manifest, manifestBytes []byte) ([]string /*kids*/, time.Time, error)`: the checks in the spec's order (see "Global Constraints" and "Failure reasons").
  - `summary.signer string` becomes `summary.notes []string`; the OK line appends `", " + strings.Join(notes, ", ")` when there are notes.
  - `checkSignatures` order: `signature.bundle` (unchanged), `signature.json` (purpose `package-signature`, `--signing-keys`), `notary-receipt.json` (purpose `notary-receipt`, `--notary-keys`), then the two require flags, then `witness_required` (still fails closed). Input checks for a present file come before loading: missing flag → `fail(name, "--signing-keys is required")` and so on, then `loadKeyList` and `loadTSARoots` (once, shared).
  - Test builder in `fixture_test.go`: `type signedOpts struct { purpose string; algs []string /*default {algP384, algMLDSA87}*/; listAlgs []string /*key list algorithms; default algs*/; mutate func(*envelope); mutateAfterStamp bool; payload map[string]any /*overrides*/; keyWindow func(alg string) (from time.Time, until, revoked *time.Time) }`. Kids are `p384-test` and `mldsa87-test`; envelope entries follow `algs` order and `func signedPackage(t, name string, o signedOpts) (pkg, keysFile, tsaFile string)`. It copies the north golden package, makes one key per algorithm and a key list, builds the payload (`purpose`, `manifest_sha256` of the package's `manifest.json`, `package`, plus `o.payload`) as compact JSON, signs `payload_b64`, applies `o.mutate`, stamps `canonicalWithoutToken()` with a `newTestTSA` at `now`, and writes `name` into the package. Default key window: `[now-1h, null)`, not revoked.

- [ ] **Step 1: Write the failing tests** in `verify/detached_test.go`. Each runs `runCLI("--signing-keys", keys, "--tsa-root", tsa, pkg)` (or `--notary-keys` for a receipt) unless it says otherwise.
  - `TestDetachedSignatureOK`: exit 0; stdout contains `signed by p384-test + mldsa87-test at <token time>` (RFC 3339 UTC).
  - `TestDetachedReceiptOK`: `notary-receipt.json` with purpose `notary-receipt` and `--notary-keys`: exit 0, stdout contains `witnessed by p384-test + mldsa87-test at <token time>`.
  - `TestDetachedBothFiles`: both files, same key list passed to both options: exit 0, both notes, `signed by` first.
  - `TestDetachedInputsRequired`: no `--signing-keys` → exit 1 `signature.json: --signing-keys is required`; no `--tsa-root` → `signature.json: --tsa-root is required`; a receipt with only `--signing-keys` → `notary-receipt.json: --notary-keys is required`.
  - `TestDetachedInputsInsidePackage`: the key list or the TSA root copied into the package and passed from there → exit 2.
  - `TestDetachedTokenImprint`: `mutate` changes `payload_b64` after stamping (builder flag `mutateAfterStamp bool`) → exit 1, stderr contains `signature.json: tsa_token_b64:` and `don't match`.
  - `TestDetachedTokenOtherTSA`: `--tsa-root` from a second test TSA → exit 1 `signature.json: tsa_token_b64:`.
  - `TestDetachedUnknownAlgorithm`: an extra entry with algorithm `PQ_SIGN_SLH_DSA` → exit 1 `unknown algorithm PQ_SIGN_SLH_DSA`.
  - `TestDetachedKeyNotListed`, `TestDetachedKeyAlgorithmMismatch`, `TestDetachedKeyExpired` (window `[now-2h, now-1h)`), `TestDetachedKeyRevoked` (revoked `now-1m`): exit 1 with the matching key reason.
  - `TestDetachedOldKeyStillValid`: P-384 window `[now-2h, now+1m)`: exit 0 (validity is judged at the token's time, not today).
  - `TestDetachedBadSignature`: one byte of the ML-DSA signature flipped before stamping → exit 1 `signature by mldsa87-test does not verify`.
  - `TestDetachedDowngrade`: `algs: {algP384}`, `listAlgs: {algP384, algMLDSA87}` → exit 1 `no PQ_SIGN_ML_DSA_87 signature, but key mldsa87-test was valid at`.
  - `TestDetachedDowngradeRetiredKeyOK`: same, but the ML-DSA key's window ended before the token → exit 0.
  - `TestDetachedPurposeSwap`: a receipt-purpose envelope written as `signature.json` → exit 1 `purpose "notary-receipt" is not "package-signature"`.
  - `TestDetachedManifestDigest`: payload `manifest_sha256` of other bytes → exit 1 `manifest_sha256 does not match manifest.json`; uppercase hex of the right digest also fails.
  - `TestDetachedPackageName`: payload `package` `"other"` → exit 1 `package "other" does not match manifest.json`.
  - `TestDetachedReformattedEnvelope`: the written file re-indented with `\r\n` → exit 0.
  - `TestDetachedNotAnEnvelope`: `{}` → exit 1 `signature.json: not a lacrel-signature-v1 envelope`; a 300 KiB file → exit 1.
  - `TestDetachedKeyListUnreadable`: `--signing-keys` naming a missing file → exit 2.
  - `TestRequireSignatureAcceptsSignatureJSON`: `--require-signature` with only `signature.json` → exit 0; with neither → exit 1 `--require-signature: no signature.bundle or signature.json`.
  - `TestRequireNotaryReceipt`: with a receipt → exit 0; without → exit 1 `--require-notary-receipt: no notary-receipt.json`.
- [ ] **Step 2: Run** `go test -run 'Detached|RequireSignature|RequireNotary' ./...`. Expected: FAIL (unknown flag `-signing-keys` / undefined `checkDetached`).
- [ ] **Step 3: Implement** `checkDetached` and the `main.go` changes. Read the file with `r.Open` plus `io.LimitReader(f, 256<<10+1)`; more than 256 KiB fails as `not a lacrel-signature-v1 envelope: over 256 KiB`.
- [ ] **Step 4: Update part-1 tests.** In `bundle_test.go`, `TestPartTwoInputsFailClosed` keeps only the `witness_required` case (rename it `TestWitnessRequiredFailsClosed`). The `--require-signature` test expects the new reason. Run `go vet ./... && go test ./...` and the golangci-lint command from CI (`go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run ./...`). Expected: PASS, golden and tamper cases unchanged.
- [ ] **Step 5: Commit** `feat(verify): check signature.json and notary-receipt.json`.

### Task 5: KMS placeholder, docs and changelog

**Files:** Create `verify/testdata/kms/README.md`, `verify/kms_test.go`. Modify `docs/spec.md`, `README.md`, `CHANGELOG.md`, `.gitattributes`.

**Interfaces:**
- Consumes: `parsePublicKey`, `verifySignature` (Task 1).

- [ ] **Step 1: Write the test** `TestKMSMLDSA87Fixture` in `verify/kms_test.go`. If `testdata/kms/signature` does not exist, `t.Skip("no Cloud KMS ML-DSA-87 signature yet; see testdata/kms/README.md")`. Otherwise read `public_key.pem`, `message` and `signature` (raw bytes), then `parsePublicKey(algMLDSA87, pem)` and `verifySignature(algMLDSA87, pub, message, signature)` must return nil.
- [ ] **Step 2: Run** `go test -run KMS -v ./...`. Expected: `SKIP` with that message.
- [ ] **Step 3: Write** `verify/testdata/kms/README.md`: what the three files are and how to make them once the first `PQ_SIGN_ML_DSA_87` key exists (`gcloud kms keys versions get-public-key … --output-file public_key.pem`; a short `message`; `gcloud kms asymmetric-sign … --input-file message --signature-file signature`). Add `verify/testdata/kms/** -text` to `.gitattributes`.
- [ ] **Step 4: Spec.** In "Signature algorithms", replace "A signature from the first signer key confirms it before `lacrel-verify` checks `signature.json`, and becomes a test fixture." with: "A signature from the first signer key confirms it and becomes the test fixture `verify/testdata/kms/`; until then the ML-DSA check is tested only against Go's own ML-DSA signer."
- [ ] **Step 5: README** (Verify a package): add `lacrel-verify <package> --signing-keys KEYS.json --tsa-root TSA.pem   # also check signature.json` and the `--notary-keys` line. Say what each flag is for, that `--require-notary-receipt` fails a package without a receipt, and that `--require-signature` accepts either signature file. Remove "A package with `signature.json`, `notary-receipt.json` … fails (exit 1) until `lacrel-verify` can check those"; keep that `"witness_required": true` still fails.
- [ ] **Step 6: CHANGELOG** (Unreleased, Added): `lacrel-verify` checks `signature.json` and `notary-receipt.json` (the four flags, the key list format, the TSA root). Note: the ML-DSA-87 check is not yet confirmed against a Cloud KMS signature (`verify/testdata/kms/`).
- [ ] **Step 7: Run** `go test ./...`, `.venv/bin/pytest -q`, `trunk check --no-fix`. Expected: PASS, no issues.
- [ ] **Step 8: Commit** `docs: detached signature checks in lacrel-verify`.
