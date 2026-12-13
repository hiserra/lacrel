LACREL EVIDENCE PACKAGE - longhorn-m1

What this is
AI-agent activity records (3 events across 1 runs, 2026-11-25T22:43:14Z to
2026-11-25T22:43:14Z), sealed so that any later change is detectable.
Data class: fictional-demo
Partition: tenant north
Digest coverage: input digests: 0 of 3 events; output digests: 0 of 3

What is inside
  events.jsonl   every recorded agent action, one JSON record per line
  chain.jsonl    hash chain: each entry seals the entry before it
  raw/           the scrubbed source records the events point to
  manifest.json  SHA-256 of every file except the signature files
  mappings/      the control mappings used to build the index
  index.md       which controls each event is evidence for, in plain text
  index.json     the same index, for programs

How to verify (no account, no license, standard tools)
1. File hashes - from inside this folder run:
   jq -r '.files | to_entries[] | "\(.value.sha256)  \(.key)"' manifest.json | sha256sum -c -
   Every line must print OK. Then check nothing was added (bash or zsh;
   must print nothing):
   diff <(jq -r '.files | keys[]' manifest.json | sort) \
        <(find . -type f ! -path ./manifest.json ! -path ./signature.bundle \
            ! -path ./signature.json ! -path ./notary-receipt.json | sed 's|^\./||' | sort)
2. Hash chain - H(0)=SHA256("agent-evidence-v0");
   H(n)=SHA256(hex(H(n-1)) || line n of events.jsonl without its newline).
   With Python 3 installed, from inside this folder paste these lines
   into a shell (start at the left margin):
python3 - <<'PY'
import hashlib, json, sys
prev = hashlib.sha256(b"agent-evidence-v0").hexdigest()
events = open("events.jsonl", "rb").read().splitlines()
chain = open("chain.jsonl", "rb").read().splitlines()
if len(events) != len(chain):
    sys.exit("CHAIN FAIL: event and chain counts differ")
for i, line in enumerate(events, 1):
    h = hashlib.sha256(prev.encode() + line).hexdigest()
    entry = json.loads(chain[i - 1])
    if entry["hash"] != h or entry["prev_hash"] != prev:
        sys.exit(f"CHAIN FAIL at entry {i}")
    prev = h
print("CHAIN OK")
PY
3. Signature - no sigstore signature was added at sealing. Steps 1
   and 2 show the package is internally consistent, not
   who sealed it or when; step 4 covers a later signature.
4. Detached signatures - a signature.json or notary-receipt.json beside
   manifest.json is added after sealing, so it is not in manifest.json and
   not covered by steps 1-3. Check signature.json with the signer's
   published keys and notary-receipt.json with the witness's published
   keys. To learn whether one was removed, ask that signer or witness for
   its own record of this package.

Seal date: 2026-11-23
Chain tip: 8c41af02dddccc2c255330944825d7ed89f2ac85a9660082b12add807a4767d5
Built by lacrel 0.0.0+golden (spec v1, 2026-11-18).
