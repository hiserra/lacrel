"""README.txt: what the package is, its data class, and how to check it by hand."""
from . import __version__

TEMPLATE = """\
LACREL EVIDENCE PACKAGE - {name}

What this is
AI-agent activity records ({events} events across {runs} runs, {first} to
{last}), sealed so that any later change is detectable.
Data class: {data_class}
Partition: {partition}
Digest coverage: input digests: {n_in} of {events} events; output digests: {n_out} of {events}

What is inside
  events.jsonl   every recorded agent action, one JSON record per line
  chain.jsonl    hash chain: each entry seals the entry before it
  raw/           the scrubbed source records the events point to
  manifest.json  SHA-256 of every file except the signature files
{mappings_line}{signature_line}
How to verify (no account, no license, standard tools)
1. File hashes - from inside this folder run:
   jq -r '.files | to_entries[] | "\\(.value.sha256)  \\(.key)"' manifest.json | sha256sum -c -
   Every line must print OK. Then check nothing was added (bash or zsh;
   must print nothing):
   diff <(jq -r '.files | keys[]' manifest.json | sort) \\
        <(find . -type f ! -path ./manifest.json ! -path ./signature.bundle \\
            ! -path ./signature.json ! -path ./notary-receipt.json | sed 's|^\\./||' | sort)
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
        sys.exit(f"CHAIN FAIL at entry {{i}}")
    prev = h
print("CHAIN OK")
PY
3. Signature - {signature_step}
4. Detached signatures - a signature.json or notary-receipt.json beside
   manifest.json is added after sealing, so it is not in manifest.json and
   not covered by steps 1-3. Check signature.json with the signer's
   published keys and notary-receipt.json with the witness's published
   keys. To learn whether one was removed, ask that signer or witness for
   its own record of this package.

Seal date: {date}
Chain tip: {tip}
Built by lacrel {version} (spec v1, 2026-11-18).
"""


def partition_text(partition: dict) -> str:
    tenant = partition.get("tenant")
    return f"tenant {tenant}" if tenant else "untenanted: gateway-level refusals"


def render(*, name, date, tip, data_class, events, has_mappings, signer, partition):
    runs = len({e.run_id for e in events})
    if signer:
        identity, issuer = signer
        signature_line = "  signature.bundle  a sigstore signature over manifest.json\n"
        signature_step = (
            "with sigstore installed (pip install sigstore):\n"
            "   sigstore verify identity --offline --bundle signature.bundle manifest.json \\\n"
            f"     --cert-identity {identity} --cert-oidc-issuer {issuer}")
    else:
        signature_line = ""
        signature_step = ("no sigstore signature was added at sealing. Steps 1\n"
                          "   and 2 show the package is internally consistent, not\n"
                          "   who sealed it or when; step 4 covers a later signature.")
    mappings_line = ("  mappings/      the control mappings used to build the index\n"
                     "  index.md       which controls each event is evidence for, in plain text\n"
                     "  index.json     the same index, for programs\n"
                     if has_mappings else "")
    return TEMPLATE.format(
        name=name, events=len(events), runs=runs,
        first=events[0].recorded_at if events else "-",
        last=events[-1].recorded_at if events else "-",
        data_class=data_class, partition=partition_text(partition),
        n_in=sum(1 for e in events if e.input_digest),
        n_out=sum(1 for e in events if e.output_digest),
        mappings_line=mappings_line,
        signature_line=signature_line, signature_step=signature_step,
        date=f"{date[:4]}-{date[4:6]}-{date[6:]}", tip=tip, version=__version__,
    ).encode("utf-8")
