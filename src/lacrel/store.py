"""The normalized local store that collect writes and package reads.

<store>/events.jsonl        canonical event lines, sorted, unique event_id
<store>/raw/<source>/*.json  scrubbed raw records named by raw_ref
<store>/partition.json      which source and tenant this store holds
<store>/cursor.json         newest source time collected; never packaged
"""
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

if sys.platform != "win32":
    import fcntl

from . import canonical
from .errors import EvidenceError
from .schema import Event


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.events_path = self.root / "events.jsonl"
        self.partition_path = self.root / "partition.json"
        self.cursor_path = self.root / "cursor.json"

    def partition(self) -> dict | None:
        if not self.partition_path.exists():
            return None
        try:
            partition = json.loads(self.partition_path.read_bytes())
        except ValueError:
            raise EvidenceError(f"{self.partition_path} is not valid JSON") from None
        if not isinstance(partition, dict):
            raise EvidenceError(f"{self.partition_path} is not a JSON object; store was edited")
        return partition

    def cursor(self) -> datetime | None:
        """Newest source time already collected; None reads the whole log."""
        if not self.cursor_path.exists():
            return None
        try:
            return datetime.fromisoformat(json.loads(self.cursor_path.read_bytes())["completed_at"])
        except (ValueError, KeyError, TypeError):
            raise EvidenceError(f"{self.cursor_path} is not a valid cursor; delete it to re-read the whole log") from None

    def lines(self) -> list[bytes]:
        if not self.events_path.exists():
            return []
        return self.events_path.read_bytes().splitlines(keepends=True)

    def events(self) -> list[tuple[Event, bytes]]:
        """Every stored event with its exact line bytes, checked canonical."""
        out = []
        seen: set[str] = set()
        for n, line in enumerate(self.lines(), 1):
            event = Event.from_line(line)
            if canonical.event_line(event.model_dump()) != line:
                raise EvidenceError(f"{self.events_path} line {n}: not canonical; store was edited")
            if event.event_id in seen:
                raise EvidenceError(f"{self.events_path} line {n}: duplicate event {event.event_id}; "
                                    "store was edited")
            seen.add(event.event_id)
            out.append((event, line))
        return out

    def add(self, pairs: list[tuple[Event, dict]], partition: dict, cursor: datetime | None = None) -> int:
        """Add events and raw records. All-or-nothing; returns the count added.

        `partition` ({"source": ..., "tenant": ...}) must match the store's own;
        a new store is claimed for it even when no events are added. A store
        another collect is writing is refused, so two runs never interleave.
        `cursor` is saved after the events, and only ever moves forward.
        """
        with _locked(self.root):
            added = self._add(pairs, partition)
            if cursor is not None:
                old = self.cursor()
                if old is None or cursor > old:
                    _atomic_write(self.cursor_path, canonical.event_line({"completed_at": cursor.isoformat()}))
            return added

    def _add(self, pairs: list[tuple[Event, dict]], partition: dict) -> int:
        claimed = self.partition()
        if claimed is not None and claimed != partition:
            raise EvidenceError(f"store {self.root} holds partition {claimed}, not {partition}")
        if claimed is None and (self.events_path.exists() or (self.root / "raw").exists()):
            raise EvidenceError(f"store {self.root} has data but no partition.json; "
                                "it cannot be claimed for a partition")
        existing = {e.event_id: line for e, line in self.events()}
        new_lines: dict[str, bytes] = {}
        new_raw: dict[Path, bytes] = {}
        for event, raw in pairs:
            line = canonical.event_line(event.model_dump())
            raw_bytes = canonical.line(raw)
            raw_path = self.root / event.raw_ref
            seen = existing.get(event.event_id) or new_lines.get(event.event_id)
            if seen is not None:
                old_raw = new_raw.get(raw_path) or (raw_path.read_bytes() if raw_path.exists() else None)
                if seen != line or old_raw != raw_bytes:
                    raise EvidenceError(f"conflict: event {event.event_id} already stored with different content")
                continue
            new_lines[event.event_id] = line
            new_raw[raw_path] = raw_bytes
        if claimed is None:
            _atomic_write(self.partition_path, canonical.event_line(partition))
        if not new_lines:
            return 0
        for path, data in new_raw.items():
            _atomic_write(path, data)
        merged = [Event.from_line(line) for line in list(existing.values()) + list(new_lines.values())]
        merged.sort(key=Event.sort_key)
        _atomic_write(self.events_path, b"".join(canonical.event_line(e.model_dump()) for e in merged))
        return len(new_lines)


@contextmanager
def _locked(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":  # shortcut: no flock, so two collects into one store can still race there
        yield
    else:
        fd = os.open(root, os.O_RDONLY)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise EvidenceError(f"store {root} is in use by another collect; "
                                    "run again when it ends") from None
            yield
        finally:
            os.close(fd)


def _atomic_write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
