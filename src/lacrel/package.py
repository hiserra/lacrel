"""package: seal a store into the SPEC on-disk package format."""
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

from . import canonical, chain, index, manifest, mapping, readme, trace
from .errors import EvidenceError
from .store import Store

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def check_name(name: str, data_class: str) -> None:
    if not NAME.match(name):
        raise EvidenceError(f"bad --name {name!r}: use lowercase letters, digits, and '-'")
    if not data_class.strip() or "\n" in data_class:
        raise EvidenceError("--data-class must be one non-empty line")


def _check_args(name, date, data_class):
    check_name(name, data_class)
    try:
        if not re.fullmatch(r"\d{8}", date):
            raise ValueError
        datetime.strptime(date, "%Y%m%d")
    except ValueError:
        raise EvidenceError(f"bad --date {date!r}: use YYYYMMDD") from None


def build(store: Path, *, name: str, out: Path, data_class: str, date: str,
          mappings: Path | None = None, signer: tuple[str, str] | None = None) -> Path:
    """Write the package under `out` and return its path. Unsigned; see sign.py."""
    _check_args(name, date, data_class)
    partition = Store(store).partition()
    if partition is None:
        raise EvidenceError(f"store {store} has no partition.json; run collect into it first")
    pairs = Store(store).events()
    if not pairs:
        raise EvidenceError(f"store {store} has no events")
    pairs.sort(key=lambda p: p[0].sort_key())
    events = [e for e, _ in pairs]
    lines = [line for _, line in pairs]
    # Checked before any work, so a bad mapping file leaves nothing behind.
    maps = mapping.load(mappings) if mappings is not None else []

    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=out, prefix=".staging-"))
    try:
        for e in events:
            src = Path(store) / e.raw_ref
            if not src.is_file():
                raise EvidenceError(f"store is missing {e.raw_ref}")
            dst = staging / e.raw_ref
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
        (staging / "events.jsonl").write_bytes(b"".join(lines))
        entries, tip = chain.build(lines)
        (staging / "chain.jsonl").write_bytes(b"".join(entries))
        trace.write(staging, events, data_class)
        if mappings is not None:
            (staging / "mappings").mkdir()
            for m in maps:
                (staging / "mappings" / m.file).write_bytes((Path(mappings) / m.file).read_bytes())
            idx = index.build(events, maps, name=name, data_class=data_class, partition=partition)
            (staging / "index.json").write_bytes(canonical.event_line(idx))
            (staging / "index.md").write_bytes(index.render_md(idx))
        (staging / "README.txt").write_bytes(readme.render(
            name=name, date=date, tip=tip, data_class=data_class, events=events,
            has_mappings=mappings is not None, signer=signer, partition=partition))
        manifest.write(staging, package=name, chain_tip=tip, event_count=len(events))

        target = out / f"{name}-{date}-{tip[:8]}"
        if target.exists():
            raise EvidenceError(f"{target} already exists")
        staging.rename(target)
        return target
    finally:
        if staging.exists():
            shutil.rmtree(staging)
