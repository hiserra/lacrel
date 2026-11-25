"""Hash chain. H(0)=SHA256("agent-evidence-v0"); H(n)=SHA256(hex(H(n-1)) || line_n).

line_n is the stored event line without its trailing newline. Hashing stored
bytes, never re-serialized JSON, keeps every implementation in step.
"""
import hashlib
import json

from . import canonical

# Format constant from before the lacrel rename; M0 packages depend on it. Never change.
GENESIS = hashlib.sha256(b"agent-evidence-v0").hexdigest()


def _link(prev: str, line: bytes) -> str:
    return hashlib.sha256(prev.encode("ascii") + line.rstrip(b"\n")).hexdigest()


def build(lines: list[bytes]) -> tuple[list[bytes], str]:
    """Return canonical chain lines and the tip."""
    prev, entries = GENESIS, []
    for line in lines:
        h = _link(prev, line)
        event_id = json.loads(line)["event_id"]
        entries.append(canonical.event_line({"event_id": event_id, "hash": h, "prev_hash": prev}))
        prev = h
    return entries, prev

