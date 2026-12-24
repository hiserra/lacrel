# lacrel

Seal AI agent run records into a dated, hash-chained, signed evidence package
that a reviewer can check offline, without an account or a license.

Status: pre-release (milestone M2). `collect` reads the
[agentgateway](https://agentgateway.dev) request log, `package` seals it, and
`map` tags each event with the controls it is evidence for, and the
standalone Go binary `lacrel-verify` checks a sealed package. Content digests
and checks for the detached signature files come next. The package format is
pinned by golden fixtures in `tests/golden/`; every verifier must also reject
the broken copies in `tests/tamper/`.

## Install

```bash
pipx install --pre lacrel     # or: pip install --pre lacrel
```

Python 3.12 or later. `--pre` allows pre-releases, which is all lacrel has
until 0.1.0. For optional public keyless Sigstore signing, install the extra
(`pip install --pre 'lacrel[sigstore]'`). Documentation lives at
[lacrel.dev](https://lacrel.dev); to work on lacrel itself, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Use

1. Set up the gateway. Merge
   [`examples/agentgateway/lacrel-logging.yaml`](https://github.com/hiserra/lacrel/blob/main/examples/agentgateway/lacrel-logging.yaml)
   into your agentgateway config. It writes the request log to SQLite with
   metadata only (no prompts or completions) and adds the `lacrel.*` fields.
   Give every API key `name` and `tenant` metadata.

2. Collect one store per tenant. The gateway log holds every tenant's calls;
   each store holds one tenant's, so each customer gets only their own:

   ```bash
   lacrel collect --source agentgateway --db agentgateway.db --store stores/north --tenant north
   lacrel collect --source agentgateway --db agentgateway.db --store stores/south --tenant south
   lacrel collect --source agentgateway --db agentgateway.db --store stores/gateway --untenanted
   ```

   `--untenanted` collects the calls refused before a key matched (for
   example a missing key). They are the operator's evidence, not a
   customer's. Together the runs cover every row exactly once. A store
   remembers its tenant, and collecting another tenant into it is refused.

   The database is opened read-only. The scrubber redacts emails, SSNs and US
   phone numbers in the error, model, refusal-code, run ID and request ID
   fields before anything is written; `--scrub-patterns FILE` adds regexes,
   one per line. Re-collecting adds nothing new; a changed record with a
   known id is refused.

   A store remembers the newest call it collected (`cursor.json`, never
   packaged). The next collect reads only calls that completed after one
   hour before that, so a run stays fast as the log grows. Delete
   `cursor.json` to read the whole log again. Run one collect per store at
   a time; a second one is refused while the first is writing.

   If the gateway captured request bodies (`has_payload = 1`), `collect`
   stops, because those bodies may hold protected data. Pass
   `--allow-payload-rows` if that is intended. lacrel never reads the bodies,
   and each raw record shows whether one was captured.

3. Optional: tag events with controls. A mapping file (TOML) names a
   framework and rules; each rule matches events by `source`, `action`,
   `verdict`, or `target` (glob) and lists the controls they are evidence
   for. Starter files for SOC 2, HIPAA, NIST AI RMF, and Texas TRAIGA are in
   [`examples/mappings/`](https://github.com/hiserra/lacrel/tree/main/examples/mappings). They are illustrative: check
   the control wording against the primary source before you rely on them.
   Preview the index a package would hold:

   ```bash
   lacrel map stores/north --mappings examples/mappings \
     --name clinic-demo --data-class "fictional demo data"
   ```

   `map` prints `index.md` (add `--json` for `index.json`) and writes
   nothing.

4. Seal a package, one per store:

   ```bash
   lacrel package stores/north --name clinic-demo --out out/ \
     --data-class "fictional demo data" --date 20261123 \
     --mappings examples/mappings
   ```

   Without `--mappings`, the package has no `index.md` or `index.json`.

   The output folder is `<name>-<YYYYMMDD>-<first 8 hex of the chain tip>`.
   Its `README.txt` names the tenant, says how many events carry prompt and
   response digests (none, with metadata-only logging), and explains how to
   check the package with `jq`, `sha256sum`, and `python3`.

   Leave packages of confidential or regulated workloads unsigned at seal
   time. A signer or witness can add a detached `signature.json` or
   `notary-receipt.json` (a private KMS signature and an RFC 3161 timestamp,
   no public log) beside `manifest.json` later. `manifest.json` leaves out
   those two names in the top folder, so adding one does not change the
   sealed package. For the same reason the package cannot show that one was
   removed: the signer's own record of the package shows that. lacrel does
   not write these files, and `lacrel-verify` does not check them yet: a
   package that holds one fails verification until it can.

   For public or non-confidential artifacts, install `lacrel[sigstore]` and add
   `--sign --signer-identity ID --signer-issuer URL` to sign `manifest.json`
   with Sigstore. **The signer identity, timestamp, and package digest are
   written to the public Rekor log permanently.** Use a role or CI workflow
   identity, never a personal address or private customer workload.

## Verify a package

`lacrel-verify` is one static binary for Linux, macOS and Windows. It needs
no Python, account or network. Each release attaches the binaries, the
`lacrel` wheel and sdist (the same files as on PyPI), `SHA256SUMS`, and a
Sigstore bundle (`.sigstore.json`) for every file, signed by the release
workflow.

The binaries are not yet signed with an Apple or Microsoft certificate. A copy
downloaded in a browser is blocked by macOS Gatekeeper and may be blocked by
Windows SmartScreen or Smart App Control. Download with `curl -fLO <url>`
instead, then check it as below and `chmod +x` it on Linux and macOS.

```bash
# Check the download (sigstore: pip install sigstore)
sigstore verify identity --bundle SHA256SUMS.sigstore.json SHA256SUMS \
  --cert-identity "https://github.com/hiserra/lacrel/.github/workflows/release.yml@refs/tags/v<version>" \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
sha256sum -c --ignore-missing SHA256SUMS

lacrel-verify <package>
lacrel-verify <package> --identity ID --issuer URL                 # also check signature.bundle
lacrel-verify <package> --signing-keys KEYS.json --tsa-root TSA.pem   # also check signature.json
lacrel-verify <package> --notary-keys KEYS.json --tsa-root TSA.pem    # also check notary-receipt.json
```

It checks every file hash in `manifest.json`, that nothing was added, the
hash chain, the manifest totals, that every event's `raw_ref` is in the
package, and each signature file that is present, all offline:

- `signature.bundle` against the Sigstore public-good root built into the
  binary, or `--trusted-root FILE`.
- `signature.json` against the signer's published key list
  (`--signing-keys`), and `notary-receipt.json` against the witness's key
  list (`--notary-keys`). Both need `--tsa-root`, the certificate chain of
  the time-stamp authority that dated the file. Every signature must verify
  with a key that was valid at that time, and a key type the list had a
  valid key for cannot be left out. Get the key lists and the TSA chain
  from the signer and the witness ahead of time, never from the package.

A signature file that is present is checked or the run fails: it is never
skipped. `--require-signature` fails a package with neither
`signature.bundle` nor `signature.json`, and `--require-notary-receipt` one
without `notary-receipt.json`, because deleting a detached file leaves the
rest of the package valid.

Exit codes: `0` clean, `1` a check failed, `2` the package or an input could
not be read. A failure prints one line naming the file and the check, for
example `FAIL chain.jsonl: entry 2 does not match events.jsonl`. A package
with `"witness_required": true` fails (exit 1) until `lacrel-verify` can
check witness receipts.

To build it yourself: `cd verify && CGO_ENABLED=0 go build -o lacrel-verify .`
(Go 1.27.5 or later).

## Package format

```text
<name>-<YYYYMMDD>-<shorthash>/
  README.txt           plain-language description and manual checks
  events.jsonl         one RFC 8785 canonical JSON event per line, ordered
  chain.jsonl          H(0)=SHA256("agent-evidence-v0"); H(n)=SHA256(hex(H(n-1)) || line n)
  raw/                 scrubbed, allowlisted gateway log rows and TRACE trust records
  mappings/            control mappings (TOML), if supplied
  index.md             which controls each event is evidence for, if mapped
  index.json           the same index for programs, if mapped
  manifest.json        SHA-256 and size of every file except itself and the signature files
  signature.bundle     optional Sigstore bundle over manifest.json (public Rekor)
  signature.json       optional detached signature, added after sealing
  notary-receipt.json  optional witness receipt, added after sealing
```

The same input always gives the same bytes. A change to the golden fixtures
is a format change.

The full format, the signature files, and the verifier rules are in
[`docs/spec.md`](docs/spec.md). The plans each milestone was built from are in
[`docs/plans/`](docs/plans/).

## Data rules

The demo data and every fixture in this repo are fictional. Do not put
protected health information through this tool without a business associate
agreement with everyone who handles it.

## License

Apache-2.0. See `LICENSE`, `SECURITY.md`, and `CONTRIBUTING.md`.
