# lacrel

Seal AI agent run records into a dated, hash-chained, signed evidence package
that a reviewer can check offline, without an account or a license.

Status: pre-release (milestone M1). `collect` reads the
[agentgateway](https://agentgateway.dev) request log and `package` seals it.
Control mapping (`map`) and the standalone Go verifier come next. The package
format is pinned by golden fixtures in `tests/golden/`.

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

3. Seal a package, one per store:

   ```bash
   lacrel package stores/north --name clinic-demo --out out/ \
     --data-class "fictional demo data" --date 20261123
   ```

   The output folder is `<name>-<YYYYMMDD>-<first 8 hex of the chain tip>`.
   Its `README.txt` names the tenant, says how many events carry prompt and
   response digests (none, with metadata-only logging), and explains how to
   check the package with `jq`, `sha256sum`, and `python3`.

   For regulated or confidential workloads, leave `lacrel package` unsigned at
   seal time and attach a detached `signature.json` or `notary-receipt.json`
   (private KMS/HSM signature + RFC 3161 timestamp) beside `manifest.json`;
   those filenames are excluded from `manifest.json` so post-seal witnessing
   never invalidates package hashes.

   For public or non-confidential artifacts, install `lacrel[sigstore]` and add
   `--sign --signer-identity ID --signer-issuer URL` to sign `manifest.json`
   with Sigstore. **The signer identity, timestamp, and package digest are
   written to the public Rekor log permanently.** Use a role or CI workflow
   identity, never a personal address or private customer workload.

## Package format

```text
<name>-<YYYYMMDD>-<shorthash>/
  README.txt           plain-language description and manual checks
  events.jsonl         one RFC 8785 canonical JSON event per line, ordered
  chain.jsonl          H(0)=SHA256("agent-evidence-v0"); H(n)=SHA256(hex(H(n-1)) || line n)
  raw/                 scrubbed, allowlisted gateway log rows and TRACE trust records
  mappings/            control mappings, if supplied
  manifest.json        SHA-256 and size of every other file
  signature.json       optional detached signature envelope over manifest digest
  notary-receipt.json  optional external witness receipt (KMS/HSM + RFC 3161 TSA)
  signature.bundle     optional Sigstore bundle over manifest.json (public Rekor)
```

The same input always gives the same bytes. A change to the golden fixtures
is a format change.

## Data rules

The demo data and every fixture in this repo are fictional. Do not put
protected health information through this tool without a business associate
agreement with everyone who handles it.

## License

Apache-2.0. See `LICENSE`, `SECURITY.md`, and `CONTRIBUTING.md`.
