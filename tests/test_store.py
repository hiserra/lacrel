"""Store: partition.json, idempotent re-collect, conflicting duplicates."""
import pytest

from lacrel.collectors import agentgateway as agw
from lacrel.errors import EvidenceError
from lacrel.scrub import Scrubber
from lacrel.store import Store
from gateway_db import FIXTURE_ROWS, make_db

NORTH = {"source": "agentgateway", "tenant": "north"}
SOUTH = {"source": "agentgateway", "tenant": "south"}


def pairs(tmp_path, tenant, rows=FIXTURE_ROWS, name="log.db"):
    return agw.read_db(make_db(tmp_path / name, rows), Scrubber.default(), tenant)[0]


def snapshot(root):
    return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_first_collect_writes_partition(tmp_path):
    Store(tmp_path / "n").add(pairs(tmp_path, "north"), NORTH)
    assert (tmp_path / "n" / "partition.json").read_bytes() == b'{"source":"agentgateway","tenant":"north"}\n'
    Store(tmp_path / "u").add(pairs(tmp_path, None, name="u.db"), {"source": "agentgateway", "tenant": None})
    assert (tmp_path / "u" / "partition.json").read_bytes() == b'{"source":"agentgateway","tenant":null}\n'
    assert Store(tmp_path / "n").partition() == NORTH


def test_other_partition_rejected_store_untouched(tmp_path):
    store = Store(tmp_path / "s")
    store.add(pairs(tmp_path, "north"), NORTH)
    before = snapshot(tmp_path / "s")
    with pytest.raises(EvidenceError, match="partition"):
        store.add(pairs(tmp_path, "south", name="b.db"), SOUTH)
    assert snapshot(tmp_path / "s") == before


def test_empty_collect_still_claims_store(tmp_path):
    assert Store(tmp_path / "s").add([], NORTH) == 0
    assert Store(tmp_path / "s").partition() == NORTH
    assert Store(tmp_path / "x").partition() is None


def test_recollect_is_idempotent(tmp_path):
    store = Store(tmp_path / "s")
    assert store.add(pairs(tmp_path, "north"), NORTH) == 3
    before = snapshot(tmp_path / "s")
    assert store.add(pairs(tmp_path, "north", name="again.db"), NORTH) == 0
    assert snapshot(tmp_path / "s") == before


def test_conflicting_duplicate_rejected_and_store_untouched(tmp_path):
    store = Store(tmp_path / "s")
    store.add(pairs(tmp_path, "north"), NORTH)
    before = snapshot(tmp_path / "s")
    rows = list(FIXTURE_ROWS)
    rows[1] = rows[1] | {"error": "changed after the fact (fictional)"}
    with pytest.raises(EvidenceError, match="conflict"):
        store.add(pairs(tmp_path, "north", rows, name="edited.db"), NORTH)
    assert snapshot(tmp_path / "s") == before


def test_unlabelled_store_with_events_is_not_claimed(tmp_path):
    store = Store(tmp_path / "s")
    store.add(pairs(tmp_path, "south"), SOUTH)
    (tmp_path / "s" / "partition.json").unlink()
    before = snapshot(tmp_path / "s")
    with pytest.raises(EvidenceError, match="partition"):
        store.add(pairs(tmp_path, "north", name="b.db"), NORTH)
    assert snapshot(tmp_path / "s") == before


@pytest.mark.skipif(not hasattr(__import__("os"), "O_DIRECTORY"), reason="POSIX only")
def test_store_in_use_is_refused_and_untouched(tmp_path):
    # Two collects into one store at once could drop events or mix tenants.
    import fcntl
    import os
    root = tmp_path / "n"
    root.mkdir()
    north = pairs(tmp_path, "north")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(EvidenceError, match="in use"):
            Store(root).add(north, NORTH)
    finally:
        os.close(fd)
    assert snapshot(root) == {}
    assert Store(root).add(north, NORTH) > 0  # free again


def test_partition_that_is_not_an_object_is_a_store_error(tmp_path):
    (tmp_path / "s").mkdir()
    (tmp_path / "s" / "partition.json").write_bytes(b"[]\n")
    with pytest.raises(EvidenceError, match="partition.json is not a JSON object"):
        Store(tmp_path / "s").partition()


def test_duplicate_event_line_is_a_store_error(tmp_path):
    store = Store(tmp_path / "n")
    store.add(pairs(tmp_path, "north"), NORTH)
    first = store.events_path.read_bytes().splitlines(keepends=True)[0]
    store.events_path.write_bytes(store.events_path.read_bytes() + first)
    with pytest.raises(EvidenceError, match="duplicate event"):
        store.events()
