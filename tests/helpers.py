"""Package checks for tests. They redo the work independently of src/, the
way a verifier would; the shipped verifier is the Go binary (M3)."""
import hashlib
import json
from pathlib import Path

GENESIS = hashlib.sha256(b"agent-evidence-v0").hexdigest()


def replay(lines: list[bytes], entries: list[bytes]) -> int | None:
    """None if the chain holds, else the 1-based entry number that fails."""
    prev = GENESIS
    for i, line in enumerate(lines, 1):
        if i > len(entries):
            return i
        entry = json.loads(entries[i - 1])
        h = hashlib.sha256(prev.encode("ascii") + line.rstrip(b"\n")).hexdigest()
        if (entry.get("hash") != h or entry.get("prev_hash") != prev
                or entry.get("event_id") != json.loads(line).get("event_id")):
            return i
        prev = h
    return None if len(entries) == len(lines) else len(lines) + 1


def manifest_problems(root: Path) -> list[str]:
    """Problems found, one line each; empty means the manifest matches the tree."""
    listed = json.loads((root / "manifest.json").read_bytes())["files"]
    actual = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and rel not in ("manifest.json", "signature.bundle", "signature.json", "notary-receipt.json"):
            data = p.read_bytes()
            actual[rel] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    problems = [f"{rel}: missing" for rel in sorted(set(listed) - set(actual))]
    problems += [f"{rel}: not in manifest" for rel in sorted(set(actual) - set(listed))]
    problems += [f"{rel}: sha256 mismatch" for rel in sorted(set(listed) & set(actual))
                 if listed[rel] != actual[rel]]
    return problems
