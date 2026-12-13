"""manifest.json: SHA-256 and size of every file except itself and detached signatures."""
import hashlib
from pathlib import Path

from . import __version__, canonical

# Top-folder files a signer or witness adds after sealing; listing them would
# make every later signature invalidate the manifest. Paths, not names: the
# same name in a subfolder is an ordinary file and is hashed.
EXCLUDED = ("manifest.json", "signature.bundle", "signature.json", "notary-receipt.json")
# Format name, kept from before the lacrel rename so v1 packages match.
SPEC = "agent-evidence spec v1 (2026-11-18)"


def _files(root: Path) -> dict:
    files = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_file() and rel not in EXCLUDED:
            data = p.read_bytes()
            files[rel] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return files


def write(root: Path, package: str, chain_tip: str, event_count: int) -> None:
    files = _files(root)
    manifest = {
        "algorithm": "sha256",
        "chain_tip": chain_tip,
        "event_count": event_count,
        "file_count": len(files),
        "files": files,
        "generated_by": f"lacrel {__version__}",
        "package": package,
        "spec": SPEC,
        "total_bytes": sum(v["bytes"] for v in files.values()),
    }
    (root / "manifest.json").write_bytes(canonical.event_line(manifest))

