# Witness format design (`arrivals.jsonl` + `witness.jsonl`)

Status: design, 2026-12-24. Settles the witnessing format in `docs/spec.md`
("Independent witnessing") before anything is built, so the Python
packager, Hiserra Notary (trust-plane M2) and `lacrel-verify` are built
against one format. Ticket: EVID-16 (M3). The reasoning behind the
decisions, including two review passes, is in the trust-plane docs
repository (`hiserra-platform/trust-plane/docs`), `reference/witnessing/`.

## Why

A sealed package proves its content did not change after sealing. It does
not stop someone who holds the signing key from deleting or rewriting
earlier records and sealing a fresh package that looks perfect. Witnessing
fixes that: an independent witness signs a zero-PHI summary of the store
every hour, and the verifier checks that the package still agrees with
every summary the witness signed.

Today the spec lists nine receipt field names and nothing else: no
signature encoding, no meaning for `--witness-root` or `merkle_root`, no
definition of an "active window". The packager does not write
`witness.jsonl`; `lacrel-verify` fails any package with
`"witness_required": true`.

## Goals

- One public, exact format for witness summaries that a third-party witness
  could also implement.
- An event that reaches `collect` late (an earlier `recorded_at` than events
  already witnessed) never makes witnessing or verification fail, and never
  forces the customer to retry.
- Witnessed history cannot be rewritten, cut short or reset without
  detection, even by the key holder.
- Every event in a witnessed package is covered by a witness summary.
- One witnessed event can be proved on its own, without disclosing any
  other event.

## Non-goals

- Building the Notary service (trust-plane M2), its storage, WORM archive or
  Trust Room. This design states only what any witness must do.
- Content digests, lineage, or any other format change.
- A maximum allowed gap between summaries enforced by the verifier (it is
  reported, not enforced; see Verifier).

## Anti-goals (a failure even if it technically works)

- Losing "rebuild from source gives the same package fingerprint":
  `events.jsonl`, `chain.jsonl` and the chain tip in the package name stay
  byte-identical when the same source logs are collected again into a new
  store.
- Any PHI, prompt, response or event field value leaving the customer's
  environment.
- Breaking packages already sealed, or making a package without witnessing
  change in any way.

## Constraints

- Standing rule (owner, 2026-12-24): follow the relevant RFC as closely as
  possible. Here: RFC 8785 (canonical JSON), RFC 6962 and RFC 9162 (Merkle
  tree, proofs), RFC 3161 and RFC 5816 (time-stamps, including section 4's
  rules on TSA revocation and two TSAs), RFC 3339 (times). Where no RFC
  applies, reuse a format already in the binary (Sigstore trusted root).
- Canonical JSON is RFC 8785; integers within ±2^53; `\n` line endings.
- Format constants `agent-evidence-v0` and
  `agent-evidence spec v1 (2026-11-18)` never change.
- Released `lacrel-verify` versions do not check event order, and already
  fail closed on `witness_required`; both must stay true.
- Witness signatures use the `lacrel-signature` envelope (version 2, the
  same as version 1 except for a list of time-stamp tokens; see
  Time-stamps), the existing key-list format and the existing algorithms
  (`EC_SIGN_P384_SHA384`, `PQ_SIGN_ML_DSA_87`).
- No new Go dependency: `github.com/transparency-dev/merkle` (RFC 6962
  proofs and compact ranges) is already in the `lacrel-verify` binary
  through `sigstore-go`; it becomes a direct require. No new Python
  dependency: RFC 6962 hashing and proof generation are written in
  `lacrel` (about 60 lines).
- Open-core boundary: the format, the client side in `lacrel` and the
  checks in `lacrel-verify` are Apache-2.0; running the witness is the
  commercial Notary.

## Approaches considered

### How late events fit

The store keeps `events.jsonl` sorted by `(recorded_at, event_id)` and the
packager rebuilds `chain.jsonl` from that order. A late event lands in the
middle, every later chain hash changes, and every earlier witness summary
stops matching, though nothing was tampered with.

1. **Witness after a grace period, fail on later events.** Rejected
   (owner): a failure caused by a delay forces the customer to retry.
2. **Chain events in arrival order.** Rejected (owner): a store rebuilt
   from source logs in one pass orders events differently from one
   collected hour by hour, so the package fingerprint is no longer
   reproducible.
3. **Allow late events and list them.** Rejected: once old summaries stop
   matching, the verifier cannot tell an honest late event from one the key
   holder inserted.
4. **A second structure in arrival order, used only for witnessing.**
   **Selected (owner, 2026-12-24).** `events.jsonl` and `chain.jsonl` stay
   as they are; `arrivals.jsonl` lists the same events in the order
   `collect` added them, and witness summaries sign that list.

### What the arrival structure is

1. **Hash chain** (first draft). Simple, but the witness must receive one
   hash per new event to check that history only grew, and one event can
   be proved only by handing over every event before it.
2. **RFC 6962 Merkle tree.** **Selected (owner, 2026-12-24).** The witness
   checks growth from a short consistency proof (about 2·log2(n) hashes)
   and never sees per-event hashes; any one event is proved with an
   inclusion proof (about log2(n) hashes) without disclosing the others.
   Same construction as Certificate Transparency (RFC 6962/9162), Sigstore
   Rekor and the Go checksum database. Costs more code than a chain; the
   Go side reuses `transparency-dev/merkle`.

## The design

### Store

When witnessing is on for a store, the store holds three more files:

```text
<store>/witness.json     witness configuration: store_id, endpoint (no secrets)
<store>/arrivals.jsonl   arrival list: one leaf per event, append-only
<store>/witness.jsonl    witness summaries, one per line, append-only
```

- `store_id`: a random UUID (v4) created when witnessing is turned on. It
  names the store to the witness.
- Each `collect` run appends its new events to `arrivals.jsonl` in
  `(recorded_at, event_id)` order. A run that adds nothing appends nothing.
- Crash safety: two files cannot be replaced in one atomic step, so
  `events.jsonl` is always written first and `arrivals.jsonl` second.
  `arrivals.jsonl` can then only lag, never hold an event `events.jsonl`
  lacks. Every `collect`, `witness` and `package` run starts, under the
  lock, by appending any events missing from `arrivals.jsonl` in
  `(recorded_at, event_id)` order. An `arrivals.jsonl` holding an
  `event_id` not in `events.jsonl` (other than an erased entry, if erasure
  is adopted), or a `leaf_hash` that does not match its event line, is a
  store error: the command stops and names the line; nothing repairs it
  automatically, since witnessed leaves are permanent.
- Locking: `collect`, `witness` and `package` each hold the store lock for
  their whole read-and-write of the store. `package` reads `events.jsonl`,
  the raw files, `arrivals.jsonl` and `witness.jsonl` under the lock. With
  witnessing on, the lock waits (with a timeout, then a clear error)
  instead of failing at once as it does today, so the hourly timer and
  `package` do not make each other fail. The store has no lock on Windows
  today (`store.py` shortcut); witnessing needs one, so the builder adds a
  Windows lock or refuses to turn witnessing on there.
- Turning witnessing on for a store that already has events appends all of
  them, in that order, as the first batch.
- Packaging copies `arrivals.jsonl` and `witness.jsonl` into the package
  and sets `"witness_required": true` in `manifest.json`. Both files are
  listed in `manifest.json` like any other file. A store without
  witnessing produces exactly the package it produces today.

### Arrival tree (`arrivals.jsonl`)

One canonical line per leaf, in arrival order:
`{"event_id": "<uuid>", "salt": "<64 hex>", "leaf_hash": "<64 hex>"}`.

- `salt` is 32 random bytes, made when the leaf is appended.
- `leaf_hash = SHA256(0x00 || salt || line)`, where `line` is the event's
  stored line without its trailing newline: RFC 6962 leaf hashing with the
  leaf input `salt || line`. The salt makes an erased leaf unlinkable (see
  Erasure). `arrivals.jsonl` is history, not covered by the
  rebuild-from-source guarantee, so random salts cost nothing there.
- The tree over leaves `0..n-1` and its root `MTH(n)` follow RFC 6962
  section 2.1 exactly: inner nodes are `SHA256(0x01 || left || right)`,
  and an odd node is carried up, never duplicated. The empty tree's root
  is `SHA256("")`. Bitcoin's tree, which duplicates the last node and
  allowed forged roots (CVE-2012-2459), must not be used.
- Consistency and inclusion proofs follow RFC 9162 section 2.1.3 and
  2.1.4 (the same algorithms as RFC 6962, restated).
- All hashes in this format are written as lowercase hex.

### Witness summary (one line of `witness.jsonl`)

Each line is a JSON object, canonical RFC 8785 (the envelope is
`lacrel-signature-v2`, see Time-stamps):

```json
{"summary": {<lacrel-signature-v2 envelope>}}
```

- `summary` is required. It is a `lacrel-signature-v2` envelope, signed by
  the witness and timestamped by two different TSAs.
- Other members are reserved for added evidence, first of all
  `"log_proof"`: a proof that this summary is in the witness's own public
  log (see Witness rules). A member this verifier version does not know is
  not checked, never counts toward a pass, and is listed in the OK note as
  "not checked". Added evidence can only add to what `summary` proves.

The envelope's payload, canonical RFC 8785, holds at least these members;
any other member belongs to the witness, and `lacrel-verify` ignores it
(the same rule as `notary-receipt.json`):

```json
{
  "purpose": "witness-checkpoint",
  "store_id": "<uuid>",
  "partition": {"source": "agentgateway", "tenant": "<tenant>"},
  "tree_size": 500,
  "root_hash": "<MTH(500), lowercase hex>",
  "previous_size": 480,
  "previous_root": "<MTH(480), lowercase hex>"
}
```

- `partition` is the store's `partition.json` object exactly: `source`,
  and `tenant` as a string, or `null` for an untenanted store
  (`collect --untenanted`).
- The first summary of a store has `previous_size: 0` and
  `previous_root: SHA256("")`.
- Time comes from the RFC 3161 token; there are no time fields in the
  payload. A summary's window is the time between its token and the one
  before it.
- A summary with no new events (`tree_size == previous_size`) is valid and
  is sent anyway: it shows the store was alive and unchanged.
- This replaces the spec's nine-field record. `witness_signature` and
  `rfc3161_token` become the envelope's `signatures` and `tsa_tokens_b64`;
  `witness_id` becomes the `key_id` of each signature;
  `window_start`/`window_end` come from token times;
  `cumulative_event_count` becomes `tree_size`; `chain_tip` and
  `merkle_root` become `root_hash`; `window_event_count` is dropped (it
  equals `tree_size - previous_size`).

### Talking to the witness (`lacrel witness`)

A new command, run on a timer (for example hourly), sends one request per
run:

```json
{"store_id": "<uuid>",
 "partition": {"source": "agentgateway", "tenant": "<tenant>"},
 "previous_size": 480, "previous_root": "<hex>",
 "tree_size": 500, "root_hash": "<hex>",
 "consistency_proof": ["<hex>", "..."]}
```

- `consistency_proof` proves the tree of `tree_size` leaves extends the
  tree of `previous_size` leaves (RFC 9162 section 2.1.4). It is empty when
  `previous_size` is 0 or equals `tree_size`.
- Every request carries `partition`; the witness refuses one whose
  `partition` differs from the one bound to that `store_id`.
- Zero-PHI: the witness receives only tree sizes, roots and inner-node
  hashes of the proof. It never receives an event, an event field or a
  per-event hash. An event line holds metadata (actor, target, run id,
  verdict, times) and digests, never prompts or responses, and nothing in
  the request can be reversed into it.
- What the witness does learn: how many events each store has and when
  they arrived (activity volume over time). The spec says so plainly.
- The response body is the signed summary line. `lacrel witness` checks
  that the envelope parses and that its payload is exactly the summary it
  asked for (no signature or token check in Python, so no new dependencies
  and no second crypto implementation; a bad envelope can only make the
  package fail `lacrel-verify` later, which is the full check). It appends
  the line to `witness.jsonl` under the store lock.
- Lost responses: the witness may sign a summary the store never saves
  (network drop, crash before the append). A request identical to the one
  behind the witness's last summary returns that same line again (replay).
  A refused request gets a refusal body holding the witness's last summary
  line for the `store_id`; if that summary's `root_hash` equals the store's
  own `MTH(tree_size)` for that size, `lacrel witness` appends it and sends
  its request again. If it does not match (for example a store restored
  from an older backup that lacks witnessed events), the command stops with
  an error naming both sizes: witnessed events are missing from the store,
  and only the operator can restore them. (The C2SP `tlog-witness`
  protocol solves the same problem the same way, with a 409 Conflict reply
  carrying the witness's latest size.)
- The request is built from one locked snapshot of the store.
- Authentication: a bearer token from the environment variable
  `LACREL_WITNESS_TOKEN`; never stored in `witness.json`.
- The spec defines this request and response, so any witness can implement
  it; Hiserra Notary is one.

### Witness rules (every witness, not only Hiserra)

1. **Only growth.** Sign a summary only when `previous_size` and
   `previous_root` equal the witness's own last summary for that
   `store_id`, and the consistency proof checks from it to the new
   `tree_size` and `root_hash`.
2. **One request per store at a time.** Handle requests for one `store_id`
   one after another, and accept a request only if the store's last summary
   is still the one it extends (compare-and-set). Two requests extending
   the same summary must never both be signed: that is a fork, and it
   breaks the store forever.
3. **Save before answering, never roll back.** Store the signed summary
   durably before returning it. Never restore per-store state from an
   older copy (a backup restore would forget recent summaries and let the
   witness sign a fork).
4. **One active store per partition, every store listed forever** (decided
   by the owner, 2026-12-24). The witness binds each `store_id`, on its
   first summary, to the account behind `LACREL_WITNESS_TOKEN` and to its
   `partition`, and refuses a first summary for a new `store_id` when the
   account already has an active store for that partition. That stops a
   reset by mistake; it cannot stop a deliberate one, because `partition`
   is a label the customer chooses (`collect --tenant`). So the real
   protection is visibility: the witness's record lists every store the
   account ever created, active or retired, with its partition, creation
   time, first and latest summary, and (when retired) the retirement time.
   Starting over means retiring the old store first; a retirement is
   permanent.
5. **Latest summary on request.** Anyone the account authorizes (for
   Hiserra, an auditor in the Trust Room) can see each store's latest
   summary. A package cannot prove it is the latest; only the witness can.
6. **Alert the account.** Tell the account's admins at once when a store
   is created or retired, so a reset by an insider is seen within hours,
   not at the next audit.
7. **A public log of everything signed.** The witness appends every
   summary it signs to its own RFC 6962 log and, at least daily, publishes
   that log's signed root to a public transparency log (for Hiserra,
   Sigstore Rekor; a hash only, zero-PHI). This lets outsiders catch the
   witness itself signing two histories for one store or quietly dropping
   one, and gives a second, independent clock beside the TSA. When the
   proof format is defined, the witness returns `log_proof` with each
   summary line.

### Sealing (decided by the owner, 2026-12-24)

Packaging a witnessed store makes sure every event is covered: if the last
summary's `tree_size` is lower than the store's event count, `package` runs
one more `lacrel witness` exchange first. If the witness cannot be reached
or refuses, packaging stops with a clear error and writes nothing; the user
runs it again later. If the last summary already covers every event, no
request is made.

### Verifier (`lacrel-verify`)

The witness checks run whenever `witness.jsonl` or `arrivals.jsonl` is in
the top folder (a present file is always checked, as with
`signature.json`). When `manifest.json` has `"witness_required": true`, or
`--require-witness` is passed, both files are also mandatory. They are
checked with the witness's key list from `--notary-keys` and `--tsa-root`
(the same options and rules as `notary-receipt.json`). `--witness-root` is
removed from the spec. Checks, in order, each failing with exit 1:

1. `arrivals.jsonl`: every line is either a leaf (exactly `event_id`,
   `salt`, `leaf_hash`) or a tombstone (see Erasure). Each leaf's
   `leaf_hash` equals `SHA256(0x00 || salt || line)` of that event's line
   in `events.jsonl`; every `event_id` in `events.jsonl` appears in exactly
   one leaf, and no leaf names any other event.
2. Every line of `witness.jsonl` has a `summary` that is a valid envelope:
   token, key validity at the token's time, every signature, the downgrade
   rule, and `purpose == "witness-checkpoint"`.
3. All summaries share one `store_id` and one `partition`.
4. The summaries form one unbroken sequence from the start: the first has
   `previous_size 0` and `previous_root SHA256("")`; each later one's
   `previous_size`/`previous_root` equal the one before's
   `tree_size`/`root_hash`; sizes never decrease; token times never go back
   (equal times are allowed: some TSAs record whole seconds, and the links
   already prove the order).
5. Each summary's `root_hash` equals `MTH(tree_size)` over the leaves of
   `arrivals.jsonl` (computed in one pass over the leaves with a compact
   range, not once per summary).
6. The last summary's `tree_size` equals the number of leaves, which
   equals the package's event count.

On success the OK line leads with what an auditor must compare against the
witness, for example:
`last witnessed 2026-12-02T00:05Z at 500 events (store 7f3c..., agentgateway, tenant acme); witnessed 24 times by <kid> + <kid> since 2026-12-01T00:00Z, largest gap 1h02m`.

- `--require-witness` on a package without witness files fails with
  exit 1, like `--require-signature`. One file without the other fails
  with exit 1.
- What the package cannot show, and the auditor must check at the witness
  (written into `README.txt` and the spec):
  - **Freshness:** a key holder can delete the newest events together with
    the newest summaries and seal; every check passes, but the last
    summary is older than the witness's latest for that store. Compare the
    "last witnessed" line with the witness's latest summary.
  - **Resets:** look up the `store_id`, and see every other store on the
    account, active or retired.
  - **Removed witness files:** a package re-sealed without witness files
    and without `witness_required` passes unless the auditor passes
    `--require-witness`.

### Erasure (decided by the owner, 2026-12-24)

Reasoning and research: trust-plane docs `reference/witnessing/erasure.md`.
Erasure is possible and never quiet.

- `lacrel erase` removes an event's line and raw record from the store and
  turns its leaf into a tombstone:
  `{"leaf_hash": "<hex>", "erased": {"at": "<RFC 3339>", "reason": "<code>"}}`,
  plus `"cutoff": "<RFC 3339 date>"` when `reason` is `retention-expired`.
  The salt and `event_id` go (both could link the leaf back to a record).
  Reasons: `phi-scrub-miss`, `retention-expired`, `privacy-request`,
  `collected-in-error`.
- The arrival tree still verifies, because tombstones keep their leaf
  hash. `chain.jsonl` is rebuilt from the remaining events at the next
  seal, so it has no gaps; sealed packages are never changed.
- The store keeps a local `erased.jsonl` of erased `event_id`s, never
  copied into a package, so `collect` does not bring an erased record back
  from the source log. A `phi-scrub-miss` entry allows the record to be
  collected again once the scrubber is fixed (it returns as a new leaf).
  `privacy-request` also needs the customer to purge the source system.
- Every erasure is reported to the witness (`store_id`, leaf position,
  time, reason, cutoff; no content). The witness records it permanently
  and alerts the account's admins (witness rule 6). An erasure the witness
  was not told about is detectable: the witness's record lists every
  reported position.
- Verifier: tombstones pass and are counted by reason in the OK line;
  `--no-erasures` fails any package that has one. For `retention-expired`,
  the verifier finds when each tombstone was **first witnessed** (the token
  time of the first summary whose `tree_size` covers its position); one
  first witnessed before `cutoff` is confirmed old, the rest are listed as
  "retention erasure not confirmed by witness time" (not a failure: late
  arrivals are legitimate, but a retention erasure of a recent event always
  shows up there).
- Not solved: a litigation hold. The tool cannot know about one; the
  witness's dated record of every erasure is what a court would examine.

### Time-stamps (decided by the owner, 2026-12-24)

Reasoning and research: trust-plane docs
`reference/witnessing/tsa-revocation.md`. `lacrel-verify` cannot check TSA
revocation offline (the library does no CRL/OCSP check), so trust is
expressed in the trust file, as RFC 3161 section 4 describes.

- **Trust file:** `--tsa-root` takes a Sigstore `trusted_root.json`; its
  `timestampAuthorities` entries give each TSA a certificate chain and a
  `validFor` range, and a token counts only when its time is inside its
  TSA's range. A retired TSA (RFC 3161 section 4 item 1: earlier tokens
  stay valid) gets a `validFor` end; a compromised TSA (item 2: no token
  can be trusted) is removed from the file. The plain PEM form of
  `--tsa-root` is dropped (nobody uses it yet), for `signature.json` and
  `notary-receipt.json` too.
- **Two TSAs:** RFC 3161 section 4's remedy for a compromised TSA is "two
  time-stamp tokens from two different TSAs". A new envelope version,
  `lacrel-signature-v2`, replaces `tsa_token_b64` with `tsa_tokens_b64`, a
  list of RFC 3161 tokens over the same bytes (the envelope without
  `tsa_tokens_b64`, RFC 8785). Witness summaries use v2 and must carry
  tokens from at least two different trust-file entries. The verifier
  checks every token and uses the **latest** time for key validity, so
  backdating takes both TSAs. The tokens must agree: RFC 3161 section 2.4.2
  has each TSA state its own `accuracy` around `genTime`, so for every two
  tokens, `|genTime1 - genTime2| <= accuracy1 + accuracy2 + 60 seconds`
  (60 s is the most the witness may take between its two TSA requests; it
  retries before saving otherwise). A token without `accuracy` is refused:
  without it, "agree" has no meaning. Tokens that disagree mean one TSA's
  clock is wrong or its key is misused, so the summary fails. `lacrel-signature-v1` (one token) stays valid for
  `signature.json` and `notary-receipt.json`; those may move to v2.
- Sigstore's `trusted_root.json` is already parsed by `sigstore-go` in the
  binary, so neither change adds a dependency.

### Spec and other documents to change

- `docs/spec.md`: Integrity model (determinism line unchanged; add the
  arrival tree), package layout (`arrivals.jsonl`), "Independent
  witnessing" rewritten to this design including the witness rules,
  Verify implementation (remove `--witness-root`, add the witness checks,
  `--require-witness` behavior and what the auditor must check at the
  witness), and the fail-closed bullet.
- `README.txt` template (`src/lacrel/readme.py`): a step for witnessed
  packages saying what to compare at the witness.
- trust-plane app repository, `docs/superpowers/specs/2026-12-13-lacrel-open-core-boundary.md`,
  "Hourly witnessing": point to the new schema and the witness rules (its
  own MR, after the lacrel spec change merges).

## Left to the builder

- Order of work and how it splits into pull requests (spec first is
  natural; packager and verifier can follow in either order).
- Exact CLI flags for `lacrel witness` and for turning witnessing on
  (endpoint, key list path, TSA roots path), within the rules above.
- HTTP details beyond the request and response bodies (path, status codes
  for refusal), as long as a refusal is distinguishable from an outage in
  the error message.
- Limits: the size of `witness.jsonl` lines; a summary with both
  signatures and a token is roughly 10-13 KiB, so a year of hourly
  summaries is roughly 90-115 MB per store.
- Test fixtures for a witnessed package, including the late-event case (an
  event with an earlier `recorded_at` collected after a summary: the
  package must verify), the freshness case (newest events and summaries
  cut: the package verifies, and the OK line shows the older last summary),
  and RFC 6962 test vectors for the Python tree code.
