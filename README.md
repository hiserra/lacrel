# lacrel

Seal AI agent run records into a dated, hash-chained, signed evidence package
that a reviewer can check offline, without an account or a license.

Status: pre-release (milestone M1). `collect` reads LiteLLM logs and `package`
seals them. Control mapping (`map`) and the standalone Go verifier come next.
The package format is pinned by golden fixtures in `tests/golden/`.

## Install

```bash
pip install -e .            # from a checkout; not on PyPI yet
```

Python 3.12 or later.

## Use

1. Get a LiteLLM log. Add the hook to LiteLLM so each call is appended as one
   JSON line (`StandardLoggingPayload`):

   ```python
   import litellm
   from lacrel.litellm_hook import EvidenceLog
   litellm.callbacks = [EvidenceLog("litellm-run.jsonl")]
   ```

   The log holds prompts and responses. Protect it like the LiteLLM database.

2. Collect it into a store. The scrubber runs before anything is written:

   ```bash
   lacrel collect --source litellm litellm-run.jsonl --store store/
   ```

   Options: `--scrub-patterns FILE` (extra regexes, one per line) and
   `--digest-only` (keep only SHA-256 digests of prompts and responses).
   Re-collecting the same log adds nothing. A changed record with a known id
   is refused.

3. Seal a package:

   ```bash
   lacrel package store/ --name clinic-demo --out out/ \
     --data-class "fictional demo data" --date 20261123
   ```

   The output folder is `<name>-<YYYYMMDD>-<first 8 hex of the chain tip>`.
   Its `README.txt` explains how to check it with `jq`, `sha256sum`, and
   `python3`. Add `--sign --signer-identity ID --signer-issuer URL` to sign
   `manifest.json` with sigstore.

   **The signer identity is written to the public Rekor log permanently.** Use a
   role or CI workflow identity, never a personal address.

## Package format

```text
<name>-<YYYYMMDD>-<shorthash>/
  README.txt        plain-language description and manual checks
  events.jsonl      one RFC 8785 canonical JSON event per line, ordered
  chain.jsonl       H(0)=SHA256("agent-evidence-v0"); H(n)=SHA256(hex(H(n-1)) || line n)
  raw/              scrubbed source records and TRACE trust records
  mappings/         control mappings, if supplied
  manifest.json     SHA-256 and size of every other file
  signature.bundle  sigstore bundle over manifest.json, if signed
```

The same input always gives the same bytes. A change to the golden fixtures
is a format change.

## Data rules

The demo data and every fixture in this repo are fictional. Do not put
protected health information through this tool without a business associate
agreement with everyone who handles it.

## License

Apache-2.0. See `LICENSE`, `SECURITY.md`, and `CONTRIBUTING.md`.
