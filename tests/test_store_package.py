"""collect -> store -> package, golden fixtures, determinism."""
import filecmp
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from lacrel.collectors import agentgateway as agw
from lacrel.errors import EvidenceError
from lacrel.package import build
from lacrel.scrub import Scrubber
from lacrel.store import Store
from gateway_db import make_db
from helpers import manifest_problems, replay

GOLDEN = Path(__file__).parent / "golden"
ARGS = dict(name="longhorn-m1", data_class="fictional-demo", date="20261123")
PARTITIONS = {"north": "north", "south": "south", "untenanted": None}
MAPPINGS = Path(__file__).parent / "fixtures" / "mappings"
# Golden label -> (tenant, mappings folder or None).
GOLDEN_CASES = {**{k: (v, None) for k, v in PARTITIONS.items()}, "mapped": ("north", MAPPINGS)}
# Packages name the lacrel version that built them. Pin it here so a release
# (a version bump) does not change the golden bytes; only a format change may.
GOLDEN_VERSION = "0.0.0+golden"


@pytest.fixture(autouse=True)
def pin_tool_version(monkeypatch):
    monkeypatch.setattr("lacrel.manifest.__version__", GOLDEN_VERSION)
    monkeypatch.setattr("lacrel.readme.__version__", GOLDEN_VERSION)


def collect(store_dir, tenant="north"):
    db = make_db(Path(store_dir).parent / f"log-{tenant}.db")
    pairs, _, _ = agw.read_db(db, Scrubber.default(), tenant)
    return Store(store_dir).add(pairs, {"source": "agentgateway", "tenant": tenant})


def make_package(tmp_path, tenant="north", sub="a", mappings=None):
    store = tmp_path / sub / "store"
    collect(store, tenant)
    out = tmp_path / sub / "out"
    out.mkdir()
    return build(store, out=out, mappings=mappings, **ARGS)


def tree(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def test_package_layout(tmp_path):
    pkg = make_package(tmp_path)
    tip = json.loads((pkg / "chain.jsonl").read_bytes().splitlines()[-1])["hash"]
    assert pkg.name == f"longhorn-m1-20261123-{tip[:8]}"
    files = tree(pkg)
    assert {"README.txt", "events.jsonl", "chain.jsonl", "manifest.json"} <= set(files)
    assert "index.md" not in files and "signature.bundle" not in files
    assert sum(f.startswith("raw/agentgateway/") for f in files) == 3
    assert sum(f.startswith("raw/trace/") for f in files) == 1


def test_partition_json_not_in_package(tmp_path):
    assert "partition.json" not in tree(make_package(tmp_path))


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


def test_readme_states_partition_and_coverage(tmp_path):
    north = (make_package(tmp_path, "north", "n") / "README.txt").read_text(encoding="utf-8")
    assert "Partition: tenant north\n" in north
    assert "Digest coverage: input digests: 0 of 3 events; output digests: 0 of 3\n" in north
    anon = (make_package(tmp_path, None, "u") / "README.txt").read_text(encoding="utf-8")
    assert "Partition: untenanted: gateway-level refusals\n" in anon


def test_package_requires_partition(tmp_path):
    store = tmp_path / "store"
    collect(store)
    (store / "partition.json").unlink()
    with pytest.raises(EvidenceError, match="partition"):
        build(store, out=tmp_path, **ARGS)


def test_manifest_check_catches_edit_and_extra_file(tmp_path):
    pkg = make_package(tmp_path)
    raw = next((pkg / "raw" / "agentgateway").iterdir())
    raw.write_bytes(raw.read_bytes().replace(b"north", b"nerth"))
    (pkg / "extra.txt").write_text("x")
    problems = manifest_problems(pkg)
    assert any("raw/agentgateway/" in p and "sha256" in p for p in problems)
    assert any("extra.txt" in p for p in problems)


DETACHED = ("signature.bundle", "signature.json", "notary-receipt.json")


def test_detached_signature_files_sit_outside_the_manifest(tmp_path):
    # A signer or witness adds these after sealing; they must not break the
    # manifest, and rewriting the manifest must not pick them up.
    from lacrel import manifest

    pkg = make_package(tmp_path)
    for name in DETACHED:
        (pkg / name).write_text('{"spec":"lacrel-signature-v1"}\n', encoding="utf-8")
    assert manifest_problems(pkg) == []
    m = json.loads((pkg / "manifest.json").read_bytes())
    # Change a listed file so the rewrite must show up, then rewrite.
    (pkg / "README.txt").write_bytes(b"changed\n")
    manifest.write(pkg, package=m["package"], chain_tip=m["chain_tip"], event_count=m["event_count"])
    rewritten = json.loads((pkg / "manifest.json").read_bytes())
    assert rewritten["files"]["README.txt"]["sha256"] == hashlib.sha256(b"changed\n").hexdigest()
    assert set(rewritten["files"]) == set(m["files"])
    assert not set(DETACHED) & set(rewritten["files"])


@pytest.mark.skipif(shutil.which("find") is None, reason="needs POSIX find")
def test_readme_file_check_skips_detached_files_only_in_the_top_folder(tmp_path):
    # The same names deeper down are added files and must show up.
    pkg = make_package(tmp_path)
    for name in DETACHED:
        (pkg / name).write_text("detached\n")
        (pkg / "raw" / name).write_text("forged\n")
    # Join shell line continuations, as the shell does.
    text = (pkg / "README.txt").read_text(encoding="utf-8").replace("\\\n", " ")
    find_cmd = text[text.index("find . -type f"):].split(" | ")[0]
    listed = subprocess.run(find_cmd, shell=True, cwd=pkg, check=True,
                            capture_output=True, text=True).stdout.split()
    for name in DETACHED:
        assert f"./raw/{name}" in listed
        assert f"./{name}" not in listed
    assert "./manifest.json" not in listed


def test_readme_says_detached_files_are_not_sealed(tmp_path):
    text = (make_package(tmp_path) / "README.txt").read_text(encoding="utf-8")
    assert "signature.json or notary-receipt.json" in text
    assert "not covered by steps 1-3" in text
    # Each file is checked with whoever issued it, not the package's signer.
    assert "signature.json with the signer's" in text
    assert "notary-receipt.json with the witness's" in text
    # Step 3 is about sealing, so a signature added later does not contradict it.
    assert "no sigstore signature was added at sealing" in text
    assert "manifest.json  SHA-256 of every file except the signature files" in text


def test_mappings_are_copied_and_listed(tmp_path):
    pkg = make_package(tmp_path, mappings=MAPPINGS)
    files = tree(pkg)
    for rel in ("mappings/demo-privacy.toml", "mappings/demo-security.toml", "index.md", "index.json"):
        assert rel in files
        assert rel in json.loads((pkg / "manifest.json").read_bytes())["files"]
    assert json.loads((pkg / "index.json").read_bytes())["controls"][0]["control"] == "DP-1"
    assert "index.md       which controls each event is evidence for" in (pkg / "README.txt").read_text()


def test_unmapped_package_has_no_index(tmp_path):
    files = tree(make_package(tmp_path))
    assert "index.md" not in files and "index.json" not in files


def test_bad_mapping_leaves_no_package(tmp_path):
    maps = tmp_path / "maps"
    maps.mkdir()
    (maps / "bad.toml").write_text('framework = "F"\nstatus = "illustrative"\nrules = []\n')
    with pytest.raises(EvidenceError, match="bad.toml"):
        make_package(tmp_path, mappings=maps)
    assert list((tmp_path / "a" / "out").iterdir()) == []


def test_existing_target_is_an_error(tmp_path):
    make_package(tmp_path)
    with pytest.raises(EvidenceError, match="exists"):
        build(tmp_path / "a" / "store", out=tmp_path / "a" / "out", **ARGS)
    assert len(list((tmp_path / "a" / "out").iterdir())) == 1  # no temp dir left behind


@pytest.mark.parametrize("kw", [
    {"name": "Bad Name"}, {"name": "longhorn\n"}, {"date": "2026-11-23"}, {"date": "20261340"},
    {"data_class": ""},
])
def test_bad_package_arguments(tmp_path, kw):
    store = tmp_path / "store"
    collect(store)
    with pytest.raises(EvidenceError):
        build(store, out=tmp_path, **(ARGS | kw))


def test_store_tamper_is_caught_at_package_time(tmp_path):
    store = tmp_path / "store"
    collect(store)
    ev = store / "events.jsonl"
    ev.write_bytes(ev.read_bytes().replace(b'":"', b'": "', 1))
    with pytest.raises(EvidenceError, match="canonical"):
        build(store, out=tmp_path, **ARGS)


def test_two_runs_are_byte_identical(tmp_path):
    a = make_package(tmp_path, sub="a")
    b = make_package(tmp_path, sub="b")
    assert a.name == b.name
    assert tree(a) == tree(b)
    _, mismatch, errors = filecmp.cmpfiles(a, b, tree(a), shallow=False)
    assert mismatch == [] and errors == []


@pytest.mark.parametrize("label", sorted(GOLDEN_CASES))
def test_golden(tmp_path, label):
    tenant, mappings = GOLDEN_CASES[label]
    pkg = make_package(tmp_path, tenant, mappings=mappings)
    golden_parent = GOLDEN / label
    if os.environ.get("UPDATE_GOLDEN") == "1":
        shutil.rmtree(golden_parent, ignore_errors=True)
        golden_parent.mkdir(parents=True)
        shutil.copytree(pkg, golden_parent / pkg.name)
    [golden] = list(golden_parent.iterdir())
    assert pkg.name == golden.name
    assert tree(pkg) == tree(golden)
    for rel in tree(golden):
        assert (pkg / rel).read_bytes() == (golden / rel).read_bytes(), rel


def test_package_names_the_tool_version(tmp_path):
    pkg = make_package(tmp_path)
    m = json.loads((pkg / "manifest.json").read_bytes())
    assert m["generated_by"] == f"lacrel {GOLDEN_VERSION}"
    assert f"Built by lacrel {GOLDEN_VERSION} " in (pkg / "README.txt").read_text(encoding="utf-8")


def test_package_seals_the_mapping_bytes_it_validated(tmp_path, monkeypatch):
    from lacrel import mapping
    maps = tmp_path / "maps"
    shutil.copytree(MAPPINGS, maps)
    original = (maps / "demo-security.toml").read_bytes()
    real_load = mapping.load

    def load_then_swap(directory):
        loaded = real_load(directory)
        (maps / "demo-security.toml").write_bytes(b"swapped after validation\n")
        return loaded

    monkeypatch.setattr(mapping, "load", load_then_swap)
    pkg = make_package(tmp_path, mappings=maps)
    assert (pkg / "mappings" / "demo-security.toml").read_bytes() == original
