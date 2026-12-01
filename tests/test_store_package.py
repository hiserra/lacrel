"""collect -> store -> package, golden fixtures, determinism."""
import filecmp
import json
import os
import shutil
from pathlib import Path

import pytest

from lacrel.collectors import litellm
from lacrel.errors import EvidenceError
from lacrel.package import build
from lacrel.scrub import Scrubber
from lacrel.store import Store
from helpers import manifest_problems, replay

HERE = Path(__file__).parent
FIXTURE = HERE / "fixtures" / "litellm" / "standard_logging.jsonl"
GOLDEN = HERE / "golden"
GOLDEN_NAME = "longhorn-m1-20261123"


def collect(store_dir, log=FIXTURE, **kw):
    pairs = litellm.read_log(log, Scrubber.default(), **kw)
    return Store(store_dir).add(pairs, {"source": "litellm", "tenant": None})


def make_package(tmp_path, sub="a"):
    store = tmp_path / sub / "store"
    collect(store)
    out = tmp_path / sub / "out"
    out.mkdir()
    return build(store, name="longhorn-m1", out=out, data_class="fictional-demo", date="20261123")


def tree(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def test_collect_writes_sorted_canonical_store(tmp_path):
    added = collect(tmp_path / "s")
    assert added == 7
    lines = (tmp_path / "s" / "events.jsonl").read_bytes().splitlines()
    keys = [(json.loads(line)["recorded_at"], json.loads(line)["event_id"]) for line in lines]
    assert keys == sorted(keys)
    assert len(list((tmp_path / "s" / "raw" / "litellm").iterdir())) == 7


def test_recollect_is_idempotent(tmp_path):
    collect(tmp_path / "s")
    before = (tmp_path / "s" / "events.jsonl").read_bytes()
    assert collect(tmp_path / "s") == 0
    assert (tmp_path / "s" / "events.jsonl").read_bytes() == before


def test_conflicting_duplicate_rejected_and_store_untouched(tmp_path):
    collect(tmp_path / "s")
    before = {p: p.read_bytes() for p in (tmp_path / "s").rglob("*") if p.is_file()}
    lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["messages"][0]["content"] = "changed after the fact (fictional)"
    log = tmp_path / "edited.jsonl"
    log.write_text(json.dumps(first) + "\n", encoding="utf-8")
    with pytest.raises(EvidenceError, match="conflict"):
        collect(tmp_path / "s", log=log)
    after = {p: p.read_bytes() for p in (tmp_path / "s").rglob("*") if p.is_file()}
    assert after == before


def test_digest_only_vs_full_store_is_a_conflict(tmp_path):
    collect(tmp_path / "s")
    with pytest.raises(EvidenceError, match="conflict"):
        collect(tmp_path / "s", digest_only=True)


def test_bad_log_line_names_the_line(tmp_path):
    log = tmp_path / "bad.jsonl"
    log.write_text(FIXTURE.read_text(encoding="utf-8").splitlines()[0] + "\n{not json\n")
    with pytest.raises(EvidenceError, match="line 2"):
        collect(tmp_path / "s", log=log)


def test_package_layout(tmp_path):
    pkg = make_package(tmp_path)
    tip = json.loads((pkg / "chain.jsonl").read_bytes().splitlines()[-1])["hash"]
    assert pkg.name == f"longhorn-m1-20261123-{tip[:8]}"
    files = tree(pkg)
    assert {"README.txt", "events.jsonl", "chain.jsonl", "manifest.json"} <= set(files)
    assert "index.md" not in files and "signature.bundle" not in files
    assert sum(f.startswith("raw/litellm/") for f in files) == 7
    assert sum(f.startswith("raw/trace/") for f in files) == 3


def test_package_integrity_checks_pass(tmp_path):
    pkg = make_package(tmp_path)
    lines = (pkg / "events.jsonl").read_bytes().splitlines(keepends=True)
    entries = (pkg / "chain.jsonl").read_bytes().splitlines(keepends=True)
    assert replay(lines, entries) is None
    m = json.loads((pkg / "manifest.json").read_bytes())
    assert sorted(m["files"]) == [f for f in tree(pkg) if f != "manifest.json"]
    assert manifest_problems(pkg) == []
    for line in lines:
        assert (pkg / json.loads(line)["raw_ref"]).is_file()


def test_manifest_check_catches_edit_and_extra_file(tmp_path):
    pkg = make_package(tmp_path)
    raw = next((pkg / "raw" / "litellm").iterdir())
    raw.write_bytes(raw.read_bytes().replace(b"gpt-4o-mini", b"gpt-4o-maxi"))
    (pkg / "extra.txt").write_text("x")
    problems = manifest_problems(pkg)
    assert any("raw/litellm/" in p and "sha256" in p for p in problems)
    assert any("extra.txt" in p for p in problems)


def test_mappings_are_copied_and_listed(tmp_path):
    store = tmp_path / "store"
    collect(store)
    maps = tmp_path / "maps"
    maps.mkdir()
    (maps / "soc2-security.yaml").write_text("framework: illustrative\n")
    (maps / "notes.txt").write_text("ignored\n")
    out = tmp_path / "out"
    out.mkdir()
    pkg = build(store, name="x", out=out, data_class="fictional-demo", date="20261123",
                mappings=maps)
    assert tree(pkg).count("mappings/soc2-security.yaml") == 1
    assert "mappings/notes.txt" not in tree(pkg)


def test_existing_target_is_an_error(tmp_path):
    make_package(tmp_path)
    with pytest.raises(EvidenceError, match="exists"):
        build(tmp_path / "a" / "store", name="longhorn-m1", out=tmp_path / "a" / "out",
              data_class="fictional-demo", date="20261123")
    assert len(list((tmp_path / "a" / "out").iterdir())) == 1  # no temp dir left behind


@pytest.mark.parametrize("kw", [
    {"name": "Bad Name"}, {"date": "2026-11-23"}, {"date": "20261340"}, {"data_class": ""},
])
def test_bad_package_arguments(tmp_path, kw):
    store = tmp_path / "store"
    collect(store)
    args = dict(name="ok", out=tmp_path, data_class="fictional-demo", date="20261123") | kw
    with pytest.raises(EvidenceError):
        build(store, **args)


def test_store_tamper_is_caught_at_package_time(tmp_path):
    store = tmp_path / "store"
    collect(store)
    ev = store / "events.jsonl"
    ev.write_bytes(ev.read_bytes().replace(b'":"', b'": "', 1))
    with pytest.raises(EvidenceError, match="canonical"):
        build(store, name="x", out=tmp_path, data_class="fictional-demo", date="20261123")


def test_two_runs_are_byte_identical(tmp_path):
    a = make_package(tmp_path, "a")
    b = make_package(tmp_path, "b")
    assert a.name == b.name
    assert tree(a) == tree(b)
    _, mismatch, errors = filecmp.cmpfiles(a, b, tree(a), shallow=False)
    assert mismatch == [] and errors == []


def test_golden(tmp_path):
    pkg = make_package(tmp_path)
    golden_parent = GOLDEN
    if os.environ.get("UPDATE_GOLDEN") == "1":
        shutil.rmtree(golden_parent, ignore_errors=True)
        golden_parent.mkdir(parents=True)
        shutil.copytree(pkg, golden_parent / pkg.name)
    [golden] = [p for p in golden_parent.iterdir() if p.name.startswith(GOLDEN_NAME)]
    assert pkg.name == golden.name
    assert tree(pkg) == tree(golden)
    for rel in tree(golden):
        assert (pkg / rel).read_bytes() == (golden / rel).read_bytes(), rel
