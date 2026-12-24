# lacrel spec: evidence packages for AI agent run records

Status: spec v1 (first draft 2026-11-18). This is the design document the
plans in [`plans/`](plans/) argue from. A change to the package format
changes this file in the same pull request.

Name: `lacrel` (chosen 2026-11-24; the earlier working name
`agent-evidence` was taken on PyPI). Two format identifiers keep the old
name and never change, because packages already sealed carry them: the
chain genesis string `agent-evidence-v0` and the manifest `spec` value
`agent-evidence spec v1 (2026-11-18)`.

## Problem

Runtime AI governance tools (for example the Microsoft Agent Governance
Toolkit) enforce policy and keep audit logs, but none emits the artifact a
reviewer needs: a dated, tamper-evident, control-mapped evidence package
readable without an account or license.

## Product

Two deliverables, both Apache-2.0: a Python package, `lacrel`, with
subcommands 1–3, and a standalone Go binary, `lacrel-verify`, for step 4:

1. `collect` — pull agent run records from a source into a normalized
   local store. V0 sources: (a) the agentgateway request log (its SQLite
   `request_logs` table), (b) the Microsoft Agent Governance Toolkit audit
   export.
2. `package` — write an evidence package: event log, SHA-256 manifest,
   hash chain, optional signature (Sigstore at seal time; a detached
   `signature.json` or `notary-receipt.json` may be added later), one TRACE
   Trust Record per run.
3. `map` — emit a control-mapped index: each artifact tagged to
   SOC 2 Trust Services Criteria (security), HIPAA Security Rule
   safeguards, NIST AI Risk Management Framework functions, and TRAIGA
   duties. Human-readable summary first, machine JSON second.
4. `verify` — Go binary (see Verify implementation). Offline check of
   hashes, chain, signature, manifest completeness. Exit 0 clean, 1
   mismatch, 2 unreadable. A CI gate and an auditor's assistant can both
   trust it.

## Data flow

`source → collect (normalize) → map (preview, optional) → package (seal, with the index when mapped) → verify (prove)`

`map` annotates the store, never a sealed package: writing into a sealed
package would break its manifest. `package --mappings` seals the same index.

Normalization is the contract: both collectors emit the same event
record shape; everything downstream is source-agnostic.

### Event record (v0 JSON schema)

```json
{
  "event_id": "uuid5 of the source record id (same id on re-read)",
  "recorded_at": "RFC3339 UTC",
  "source": "agentgateway|agt|litellm",
  "run_id": "upstream run/session id",
  "actor": "agent or caller identity, as recorded upstream",
  "action": "tool call | model call | policy verdict",
  "target": "tool name or model name",
  "input_digest": "sha256 of scrubbed input, or \"\" if not captured",
  "output_digest": "sha256 of scrubbed output, or \"\" if not captured",
  "verdict": "allow|deny|escalate|n/a",
  "policy_ref": "policy id if upstream recorded one",
  "raw_ref": "path to scrubbed raw record inside the package"
}
```

Raw payloads are never inlined into the event record; digests plus a
`raw_ref` into the package's `raw/` tree keep the record small and the
package self-contained.

`source` values: `agentgateway` and `agt` are the v0 collectors. `litellm`
stays valid because the first hand-built package carries it.

Empty digest rule (metadata-only logging): `""` in `input_digest` or
`output_digest` means the source did not capture that body. It is never a
hash of a placeholder such as `{}` or `""`: a digest is present only when
the scrubbed body itself was hashed. An event with `""` digests still
proves the call happened, who made it, against what target, and with what
verdict; it does not prove content. Every package summary (`README.txt`,
and `index.md` when mapped) states digest coverage, for example
`input digests: 4 of 6 events; output digests: 2 of 6`. The 12 core keys,
and the format constants `agent-evidence-v0` and
`agent-evidence spec v1 (2026-11-18)`, do not change.

#### Content digests without content (planned)

The agentgateway collector never reads agentgateway's
`request_log_payloads` table, so every agentgateway digest is `""`: a
package proves a call happened, not what was said. A planned opt-in mode
lets the gateway capture bodies in its own database, and `collect` reads
them only to hash them. The package gets `input_digest` and
`output_digest`; the body text never enters the store or the package.

What it gives: the package still holds no bodies, so adding digests does
not add PHI to it, yet it commits to the exact content. Whether the
package can go to an auditor without a BAA is a separate question (see
Redaction and data rules), and a plain digest of a short body can be
guessed (below). If an answer is disputed later, the customer produces the
text from their own records (the gateway database, under their own BAA),
and the digest proves it is the text that was sealed on that date.

Decisions to make before building it:
- Which bytes are hashed. A digest is defined as the hash of the scrubbed
  body, but the customer holds the unscrubbed text. Either pin the
  scrubber version per package so the customer can reproduce the scrubbed
  bytes, or hash the body exactly as the gateway stored it and record that
  choice per event.
- Guessing. A short or predictable prompt can be recovered from a plain
  SHA-256 by trying candidates. Consider a keyed hash (HMAC) with a
  per-tenant key that the customer holds and discloses only to prove a
  match.
- Flags. Replace `--allow-payload-rows` with an explicit mode (for
  example `--digest-payloads`), so reading the payload table is always a
  deliberate choice. Rows without a captured body keep `""`.
- Retention. The gateway database now holds PHI; the deployment guide
  must say who owns it, how long it is kept, and that lacrel never
  copies it.

#### Optional lineage extension (backward-compatible)

For regulated deployments, an event record may carry an optional
`"lineage"` object (omitted when unused, so the 12 core keys stay
unchanged):

```json
{
  "lineage": {
    "contract_ref": "<register_id>@sha256:<64-hex canonical deployment/BAA descriptor digest>",
    "protocol_version_hash": "<64-hex sha256 of an approved protocol or policy file in raw/>",
    "human_release_ref": "<approval_id>@sha256:<64-hex approval artifact digest in raw/approvals/> (optional)"
  }
}
```

Verification and trust boundary for `"lineage"`:
- When present, `"lineage"` is serialized canonically (RFC 8785) as part
  of the event line and covered by the hash chain, manifest, and package
  signature.
- Every digest in `"lineage"` must be a bare 64-character lowercase hex
  SHA-256 (or `<id>@sha256:<64-hex>`). `verify` checks referential
  integrity by confirming the referenced files
  (`raw/contracts/<register_id>.json`, the policy file, and
  `raw/approvals/<approval_id>.json` when `human_release_ref` is present)
  exist inside the package and match their stated SHA-256 digests.
- Event hashing and package signing prove that these references were
  bound at seal time and have not been altered since; they do **not** by
  themselves authenticate an external human approver. That requires
  `raw/approvals/<approval_id>.json` to carry an independently verifiable
  signature (for example an IdP, WebAuthn or KMS assertion) checked
  against a trusted approver key outside the package.

## Package format (on-disk contract)

```text
<name>-<YYYYMMDD>-<short-hash>/
  README.txt            # plain-language: what this is, how to verify
  events.jsonl          # canonical-JSON event records, ordered
  chain.jsonl           # one chain entry per event (see below)
  raw/                  # scrubbed source records, mirrored paths (and optional contracts/approvals)
  mappings/             # control-map TOML files used at package time (only with --mappings)
  manifest.json         # SHA-256 of every file except the top-folder signature files below; totals; witness_required
  index.md              # human-readable control-mapped summary (only with --mappings)
  index.json            # machine-readable same (only with --mappings)
  signature.bundle      # optional sigstore bundle over manifest.json (public Rekor)
  signature.json        # optional detached private-key signature, added after sealing
  notary-receipt.json   # optional detached witness receipt, added after sealing
  witness.jsonl         # required when witnessing is configured; periodic zero-PHI witness receipts
```

### Integrity model

- Canonical JSON is RFC 8785, the JSON Canonicalization Scheme (JCS):
  sorted keys, no whitespace, minimal string escaping, UTF-8. One record
  per line, `\n` line endings. Records hold only strings and integers
  within ±2^53 (the I-JSON range RFC 8785 requires); no floats.
  Determinism is a hard requirement; two runs over the same input must
  produce byte-identical `events.jsonl`.
- Hash chain: `H(0) = SHA256("agent-evidence-v0")` (format constant);
  `H(n) = SHA256( H(n-1) || canonical(event_n) )`. A chain entry stores
  `H(n-1)`, `H(n)`, and `event_id`. Deleting or reordering any event
  breaks every later entry.
- Signatures. All are optional, all sit in the top folder, and none is
  listed in `manifest.json`: each signs the sealed package after sealing,
  so listing it would make every later signature change the package.
  `manifest.json` leaves out exactly the paths `manifest.json`,
  `signature.bundle`, `signature.json` and `notary-receipt.json` in the
  top folder; the same names in a subfolder are ordinary files and are
  hashed. `README.txt` step 1 skips the same four paths in its "nothing
  added" check. A signer writes its file to a temporary name in the
  package folder and renames it into place only when the whole envelope is
  written, so a crash never leaves a partial file.
  - **`signature.bundle`, Sigstore public keyless:** keyless signing over
    `manifest.json` (`lacrel[sigstore]`). Keyless signing requires the
    Rekor entry (the short-lived certificate is only valid with it); the
    bundle carries that entry, so offline verification works. The signer
    identity is public in Rekor permanently: sign with a role identity,
    never a personal address, and never for confidential workloads.
  - **`signature.json`, private-key signature:** no public log. A
    canonical JSON envelope with one or more signatures over the same
    payload (hybrid signing, for example classical plus post-quantum):

    ```json
    {
      "spec": "lacrel-signature-v1",
      "payload_b64": "<base64url of a canonical RFC 8785 JSON payload, under 1 KiB>",
      "signatures": [
        {"algorithm": "EC_SIGN_P384_SHA384", "key_id": "<kid>", "signature_b64": "<over the exact payload_b64 bytes>"},
        {"algorithm": "PQ_SIGN_ML_DSA_87", "key_id": "<kid>", "signature_b64": "<over the exact payload_b64 bytes>"}
      ],
      "tsa_token_b64": "<base64 DER RFC 3161 TimeStampResp>"
    }
    ```

    Every entry in `signatures` must verify. To stop a downgrade by
    deleting an entry, the envelope must also carry a valid signature for
    every algorithm that has a key valid at the token's time in the
    signer's published key list. An unknown `algorithm` fails.
    The timestamp covers the file's own envelope without `tsa_token_b64`.
    The verifier uses the token's time only after it confirms the token's
    `messageImprint` equals the SHA-256 of those bytes; a token with any
    other imprint fails.
    The payload must hold `"manifest_sha256"` (lowercase hex SHA-256 of
    the `manifest.json` bytes), `"package"` (equal to `manifest.json`
    `package`), and `"purpose"`: `"package-signature"` in
    `signature.json`, `"notary-receipt"` in `notary-receipt.json`. A file
    whose `purpose` does not match its name fails, so a receipt cannot
    pass as a signature or the reverse. Other payload fields belong to the
    signer. The signer publishes its public keys as a key list (`kid`,
    `algorithm`, `public_key_pem`, `valid_from`, `valid_until`,
    `revoked_at`, retired keys kept), for example at a `/.well-known/`
    path, and gives that list to the auditor. The key list is a JSON
    object, `{"keys": [...]}`, one object per key with exactly these
    members: `kid`, `algorithm`, `public_key_pem`, `valid_from` (required),
    `valid_until` and `revoked_at` (each `null` or absent when not set).
    Times are RFC 3339. A key is valid at time `t` when
    `valid_from <= t`, `t < valid_until` and `t < revoked_at`, so a token
    stamped at or after `revoked_at` does not count. A list that
    `lacrel-verify` cannot read (an unknown member, a repeated `kid`, a
    `kid` with characters that are not printable, an unknown `algorithm`,
    or a `public_key_pem` that is not one key of that algorithm) is exit 2.
  - **`notary-receipt.json`, witness receipt:** the same
    `lacrel-signature-v1` envelope, issued by an independent witness
    (notary) service over this package's manifest digest and signed with
    a key from the witness's own published key list. The payload carries
    the same required fields plus the witness's zero-PHI checkpoint
    fields.
  - **A removed detached file is not visible in the package.** Because
    these files sit outside `manifest.json`, deleting one leaves steps 1-3
    passing; `README.txt` step 4 says so and tells the reader to ask the
    signer or witness for its record. Two things catch it: the verifier
    flags `--require-signature` and `--require-notary-receipt` (below),
    for an auditor who was told the package is signed; and the signer's or
    witness's own record, which shows that a signature or receipt was
    issued for that manifest digest. A package cannot vouch for its own
    signatures.
  - **Signature algorithms (decided 2026-12-23):** each entry is checked
    over the exact `payload_b64` bytes described above.
    - `PQ_SIGN_ML_DSA_87`: pure ML-DSA-87 (FIPS 204) with an empty
      context string, checked with Go's standard library `crypto/mldsa`
      (Go 1.27). Pre-hash ML-DSA (HashML-DSA) is not accepted. This
      matches Google Cloud KMS `PQ_SIGN_ML_DSA_87`, which signs the data
      itself with pure ML-DSA; its `_EXTERNAL_MU` variants produce the
      same signatures. Google's documentation does not name the context;
      the empty context is inferred from its statement that standard
      verifiers (Tink, BoringSSL, OpenSSL) check these signatures with
      the public key alone. A signature from the first signer key
      confirms it and becomes the test fixture `verify/testdata/kms/`;
      until then the ML-DSA check is tested only against Go's own ML-DSA
      signer.
    - `EC_SIGN_P384_SHA384`: ECDSA P-384 over SHA-384, signature in
      ASN.1 DER, checked with `crypto/ecdsa`.
    - `public_key_pem` is a PEM `PUBLIC KEY` block (SubjectPublicKeyInfo),
      read with `crypto/x509.ParsePKIXPublicKey`, which returns P-384 and
      ML-DSA keys. Cloud KMS returns ML-DSA public keys in this form.
    - The RFC 3161 token is checked with
      `github.com/sigstore/timestamp-authority/v2`, which `sigstore-go`
      already uses for the same job, so it adds no code to the binary.
    The bytes the RFC 3161 token covers and the `purpose` payload field
    were confirmed with the first private signer on 2026-12-20.
- Independent witnessing (`witness.jsonl`):
  - **Threat scope:** local sealing proves content was unchanged *after*
    export, but does not stop a signer holding their own key from
    deleting earlier runs and sealing a rewritten package. Periodic
    witnessing **detects rewrites or omissions of already-witnessed
    history** and caps the unwitnessed interval to the configured cadence
    (for example 60 minutes). Events dropped *before* the first checkpoint
    or inside the current interval are not yet witnessed and must be
    accounted for by append-only log shipping or upstream request-count
    reconciliation.
  - **Atomic snapshot rule:** before requesting a witness receipt, the
    packager reads `window_event_count`, `cumulative_event_count`,
    `chain_tip`, and `merkle_root` from a **single locked snapshot** of
    `chain.jsonl` and `events.jsonl`, so concurrent appends cannot produce
    an inconsistent receipt.
  - **Receipt schema (zero-PHI):** each canonical JSON line in
    `witness.jsonl` records
    `{"window_start","window_end","window_event_count","cumulative_event_count","chain_tip","merkle_root","witness_id","rfc3161_token","witness_signature"}`,
    where `window_event_count` is the count of events with `recorded_at`
    in `[window_start, window_end)`, `cumulative_event_count` is the total
    chain length through `chain_tip`, and `chain_tip` equals
    `chain.jsonl[cumulative_event_count - 1].hash`. No prompts, responses,
    or PHI leave the customer's environment.
  - **Atomic seal:** `witness.jsonl` is finalized in a staging directory
    **before** computing `manifest.json` and `signature.bundle`, and the
    sealed package is published by atomic directory rename. Sealed
    packages are never changed in place.
  - **Fail-closed verification:** when witnessing is configured
    (`--witness-root <file>` / `--require-witness` on the verifier, or
    `"witness_required": true` in `manifest.json`), `witness.jsonl` is
    **mandatory**. A missing `witness.jsonl`, a missing checkpoint for any
    active event window, mismatched
    `window_event_count`/`cumulative_event_count`/`chain_tip`, or an
    invalid witness signature or RFC 3161 token fails verification
    (exit 1), so a rewritten package cannot bypass witnessing by deleting
    `witness.jsonl`.
- TRACE Trust Record: one JSON sidecar per run under `raw/trace/`,
  best-effort conformance to the TRACE spec v0.2 (developer preview; the
  format may move, so emission stays in one module).

## Control mapping

`mappings/*.toml`: each file maps artifact predicates (source, action,
verdict, target patterns) to control identifiers. Starter files, in
[`examples/mappings/`](../examples/mappings/):

- `soc2-security.toml` — Trust Services Criteria security series
- `hipaa-safeguards.toml` — 45 CFR 164 Subpart C, technical safeguards
- `nist-airmf.toml` — the four functions (Govern, Map, Measure, Manage)
- `traiga-duties.toml` — Texas TRAIGA (Chapter 552) duties; awaits
  counsel review

All are marked `illustrative`. Control wording is checked against the
primary source before a file is marked `checked`.

Format: TOML, read with the stdlib `tomllib` (no YAML dependency). Top
level: `framework` (text), `status` (`"illustrative"` or `"checked"`), and
`rules`. Each rule has an `id` (unique in its file), a `when` table, and
`controls`, a list of `{ id, title }`. `when` keys are `source`, `action`,
`verdict`, and `target`; each takes one value or a list. `source`,
`action`, and `verdict` values must be ones the event schema allows, so a
typo fails instead of matching nothing; `target` values are glob patterns.
A rule matches an event when every key it names matches, and any value in
a list counts. Any unknown key is an error, and so are two files for the
same framework, so a control never appears twice in the index.

`package --mappings DIR` copies the files into `mappings/` and writes
`index.md` and `index.json` before `manifest.json`, so the manifest covers
them. The index lists every control, with the events that are evidence for
it (a control no event matched shows 0), every run, the refused and
escalated calls, and the events no rule matched. `lacrel map STORE
--mappings DIR --name NAME --data-class TEXT` (the same name and data class
`package` will get; `--json` for `index.json`) prints the same index
without sealing anything.

Packages sealed before 0.1.0a4 (the hand-built first package) may carry
YAML files in `mappings/`. That stays valid: `mappings/` files are copied
as they are and covered by the manifest like any other file, and
verification checks their hashes, never their format. Only the folder
given to `--mappings` must be TOML.

## Redaction and data rules

- Fictional data only in this repository and its fixtures. No real PHI
  without a signed business associate agreement.
- `collect` applies a scrubber (regex + digest-only mode) before anything
  is written. Scrubbing happens at the boundary, not later.
- The scrubber is a safeguard, not a PHI guarantee. Its default patterns
  catch emails, US Social Security numbers and US phone numbers; names,
  record numbers and free text in other kept fields get through. A package
  is PHI-free only when the gateway logs metadata only and the customer's
  own patterns (`--scrub-patterns`) cover their identifiers. Never
  describe a package as safe to share without a BAA on the strength of the
  scrubber alone.
- `README.txt` states the data class of the contents and the digest
  coverage (see the empty digest rule).

## Verify semantics

`lacrel verify <package>`: recompute every manifest hash, replay the
chain, check each signature file that is present (only those), confirm
every `raw_ref` resolves. `signature.bundle` is checked against the given
identity, `signature.json` and `notary-receipt.json` against the given
keys. Any failure: nonzero exit with a one-line reason naming the file and
check that failed.

### Verify implementation (Go)

`lacrel-verify <package> [--identity <signer identity> --issuer <issuer URL>]
[--signing-keys <file>] [--notary-keys <file>] [--tsa-root <file>]` runs
every check above with the same exit codes. Each input is needed only when
its file is present: `--identity`/`--issuer` for `signature.bundle`,
`--signing-keys` for `signature.json`, `--notary-keys` for
`notary-receipt.json`, and `--tsa-root` for either detached file. A
present file whose input is missing fails (exit 1) rather than being
skipped.

- Why Go: one static binary (`CGO_ENABLED=0`) for Linux, macOS, and
  Windows. The auditor needs no Python, pip, account, or network.
- Hashes and chain: Go standard library (`crypto/sha256`, `encoding/json`
  only to read the `event_id` and chain fields). The verifier hashes the
  stored line bytes and never re-serializes JSON, so it needs no
  canonicalizer and cannot drift from any writer. Any writer, in any
  language, emits RFC 8785.
- Signature: `sigstore-go`. Load `signature.bundle`, build a verifier from
  the trusted root with `WithTransparencyLog(1)` and
  `WithObserverTimestamps(1)`, and verify against a policy bound to
  `manifest.json` and `NewShortCertificateIdentity(issuer, "", identity, "")`.
  All checks run offline from the bundle plus the trusted root.
- Trusted roots and keys: for `signature.bundle`, the Sigstore public-good
  `trusted_root.json` is embedded at build time and `--trusted-root
  <file>` overrides it. For the detached files, `lacrel-verify` takes the
  signer's key list as `--signing-keys <file>` and the witness's as
  `--notary-keys <file>` (fetched ahead of time; a `signature.json` is
  checked only against `--signing-keys`, a receipt only against
  `--notary-keys`), and `--tsa-root <tsa-ca-chain.pem>` (PEM
  certificates: the self-signed ones are roots, the rest intermediates;
  the token must carry the TSA's own certificate, and its imprint must
  use SHA-256). When the
  witness also issues `signature.json` from the same key list, pass that
  one file to both options. Never pass the package author's own key list
  as `--notary-keys`: a receipt shows independent witnessing only when
  its key list belongs to someone other than the party that controls
  the store, and the verifier cannot check that, so the auditor must.
  `lacrel-verify` checks offline, in order: the RFC 3161 token chain against `--tsa-root`; the
  token's `messageImprint` equals the SHA-256 of the file's own envelope
  without `tsa_token_b64`; the key named by `key_id` was valid and not
  revoked at the token's time, for every entry in `signatures`; each
  `signature_b64` over `payload_b64`; one signature for every algorithm
  with a valid key in the list; and the
  payload's `purpose`, `manifest_sha256` and `package` against this file
  and package. A detached file that is present but fails any check fails
  verification. `--require-signature` fails (exit 1) unless
  `signature.bundle` or `signature.json` is present and valid;
  `--require-notary-receipt` fails unless `notary-receipt.json` is. Never
  load a trusted root or key from inside the package: a package cannot
  vouch for itself.
- Fail-closed witness verification: when `--witness-root <file>` (or
  `--require-witness`) is passed, or `manifest.json` sets
  `"witness_required": true`, `witness.jsonl` is **required** (a missing
  file fails with exit 1). The verifier validates every receipt's
  `witness_signature` and `rfc3161_token` offline against
  `--witness-root`, confirms every active event window is covered with
  matching `window_event_count`, and confirms
  `chain.jsonl[cumulative_event_count - 1].hash == chain_tip`.
- Exit 2 (unreadable) means the verifier could not start: bad usage or an
  unknown flag, the package path is not a directory, `manifest.json` is
  missing or is not a JSON object with `algorithm`, `files`, `file_count`,
  `total_bytes`, `chain_tip`, `event_count` and `package`, or
  `--trusted-root`, `--signing-keys`, `--notary-keys` or `--tsa-root`
  cannot be read or is inside the package. Every other failure is exit 1.
  Checks run in a fixed order and the first failure is reported: manifest
  paths (each must pass Go's `fs.ValidPath` and hold no `\` or `:`),
  non-regular files (symlinks are never followed), missing, unlisted,
  size- and hash-mismatched files, the chain, the manifest totals,
  `raw_ref`, then the signature files (`signature.bundle`,
  `signature.json`, `notary-receipt.json`), then `--require-signature`
  and `--require-notary-receipt`.
- JSON keys match exactly, as RFC 8785 writes them: a key that differs
  only in case is an unknown key, and a duplicate key makes the file
  unreadable. `package` must match the writer's name rule
  (`^[a-z0-9][a-z0-9-]{0,63}$`), and control characters in a FAIL line are
  escaped, so package content cannot rewrite the verifier's output.
- An input the verifier cannot check yet fails closed: a present file or
  flag it does not know is exit 1 or exit 2, never a silent pass. A package
  with no events fails (`package` never seals an empty store).
- Shared fixtures: `tests/golden/` (must pass) and `tests/tamper/` (must
  fail with the exit code and reason in `tests/tamper/cases.json`),
  generated by `tests/make_tamper.py`.
- Releases ship binaries (`lacrel-verify_<version>_<os>_<arch>`, `.exe` on
  Windows; linux, darwin on amd64 and arm64, windows on amd64) and the
  `lacrel` wheel and sdist (the same files as on PyPI) with `SHA256SUMS`,
  each file signed with Sigstore under the release workflow's identity,
  attached to the tag's GitHub Release.

## Global constraints

- `collect`, `package`, `map`: Python 3.12+, one package, no daemon.
- `verify`: Go, one static binary, no network at verify time.
- Dependencies (allowlist): Python — `click`, `rfc8785` (Trail of Bits,
  Apache-2.0) for canonical JSON, `pydantic` for schema, `sigstore` as the
  optional extra `lacrel[sigstore]`, `pytest` for tests. Go —
  `sigstore-go`, the standard library, and
  `github.com/sigstore/timestamp-authority/v2` for RFC 3161 tokens (a
  `sigstore-go` dependency already). Tests may also use
  `github.com/digitorus/timestamp`, the token library
  `timestamp-authority/v2` is built on, to mint test tokens.
  `lacrel-verify`'s own code does not import it; it reaches the binary
  only through `timestamp-authority/v2`. Nothing AGPL, BSL, or PolyForm.
  Nothing else without a spec change.
- TDD: every behavior lands test-first. Golden fixtures pin the package
  format; a change to them is a format change. The fixtures are shared:
  the Python package writes them, and the Go verifier must pass every
  clean fixture and fail every tamper fixture.
- Release signing uses the GitHub Actions workflow identity, so no
  personal address reaches the public log.

## Non-goals

No gateway, proxy, policy engine, interception, dashboards, GRC workflow,
EU AI Act depth, or PHI handling. Runtime governance tools own
enforcement; lacrel owns proof.

## Milestones

- M0: one fictional package assembled by hand; it became the first golden
  reference for the format. Done 2026-11-20.
- M1: `collect` (agentgateway first) + `package`, byte-deterministic,
  golden-fixture tested, plus the release workflow and a first pre-release
  upload (`0.1.0a1`, 2026-12-06) to hold the PyPI name.
- M2: `map` + starter mappings; an `index.md` a non-engineer can read
  (`0.1.0a4`, 2026-12-13). Also content digests without content (above),
  not yet built.
- M3: Go `verify` binary (shared golden and tamper fixtures, release
  builds for Linux, macOS, and Windows) + AGT collector; v0.1.0 tag.
  Part 1, integrity checks and `signature.bundle`, is built; `signature.json`,
  `notary-receipt.json`, witness checks and the AGT collector remain.

Release workflow (`.github/workflows/release.yml`): builds the sdist and
wheel (`hatchling`) and tests the built wheel on every pull request, as a
required check. On a push to `main` whose version has no `v<version>` tag
yet, it tags that commit and starts itself on the tag (a merged version
bump is the release trigger; a hand-pushed `v*` tag also works). On a `v*`
tag it also fails unless the tagged commit is on `main` and the tag equals
the package version. It then publishes the
same files to TestPyPI as a rehearsal, and only if that works, to PyPI.
Both uploads use trusted publishing, with PEP 740 attestations made by the
publish action under the workflow identity (no stored API token). Each
upload runs in its own GitHub environment, `testpypi` and `pypi`; both
accept `v*` tags only, and `pypi` waits for a required reviewer.
