"""TRACE Trust Record sidecars, best effort against TRACE spec v0.2.

The TRACE format is a developer preview and may move, so every TRACE detail
lives in this one module (SPEC: Integrity model).
"""
import hashlib
import re
from pathlib import Path

from . import canonical
from .schema import Event

SPEC_LABEL = "trace-trust-record 0.2 dev-preview"
# Lowercase only: macOS and Windows disks ignore case, so "Run-A" and "run-a"
# would collide there. Any other run ID gets a hashed name.
SAFE = re.compile(r"^[a-z0-9._-]{1,128}$")


def filename(run_id: str) -> str:
    if SAFE.match(run_id) and run_id not in (".", ".."):
        return f"{run_id}.json"
    return f"run-{hashlib.sha256(run_id.encode()).hexdigest()[:16]}.json"


def write(root: Path, events: list[Event], data_class: str) -> None:
    runs: dict[str, list[Event]] = {}
    for e in events:
        runs.setdefault(e.run_id, []).append(e)
    out = root / "raw" / "trace"
    for run_id, run in sorted(runs.items()):
        transcript = hashlib.sha256()
        for e in run:
            transcript.update((root / e.raw_ref).read_bytes())
        record = {
            "data_class": data_class,
            "models": sorted({e.target for e in run if e.target}),
            "recorded_at": run[-1].recorded_at,
            "run_id": run_id,
            "sources": sorted({e.source for e in run}),
            "spec": SPEC_LABEL,
            "tool_transcript_sha256": transcript.hexdigest(),
        }
        out.mkdir(parents=True, exist_ok=True)
        (out / filename(run_id)).write_bytes(canonical.event_line(record))
