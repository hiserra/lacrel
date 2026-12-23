"""Build tests/tamper/: broken copies of the north golden package.

Every verifier must reject each case with the exit code and the reason in
cases.json. Rebuild after a format change, with lacrel installed:
.venv/bin/python tests/make_tamper.py
"""
import hashlib
import json
import shutil
from pathlib import Path

from lacrel import canonical, chain

HERE = Path(__file__).parent

SOURCE = HERE / "golden" / "north" / "longhorn-m1-20261123-8c41af02"
TAMPER = HERE / "tamper"
EXCLUDED = ("manifest.json", "signature.bundle", "signature.json", "notary-receipt.json")
RAW_1 = "raw/agentgateway/29366602-c427-5c25-a6d3-650cb3b1671f.json"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()


def _lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def _manifest(pkg: Path) -> dict:
    return json.loads((pkg / "manifest.json").read_bytes())


def _write_manifest(pkg: Path, m: dict) -> None:
    (pkg / "manifest.json").write_bytes(canonical.event_line(m))


def _reseal(pkg: Path, **overrides) -> None:
    """Recompute files, file_count and total_bytes; keep the rest."""
    m = _manifest(pkg)
    files = {}
    for p in sorted(pkg.rglob("*")):
        rel = p.relative_to(pkg).as_posix()
        if p.is_file() and rel not in EXCLUDED:
            data = p.read_bytes()
            files[rel] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    m.update(files=files, file_count=len(files),
             total_bytes=sum(v["bytes"] for v in files.values()), **overrides)
    _write_manifest(pkg, m)


def _rechain(pkg: Path) -> str:
    entries, tip = chain.build(_lines(pkg / "events.jsonl"))
    (pkg / "chain.jsonl").write_bytes(b"".join(entries))
    return tip


def _edit_line(path: Path, n: int, old: bytes, new: bytes) -> None:
    lines = _lines(path)
    assert old in lines[n - 1], (path, n, old)
    lines[n - 1] = lines[n - 1].replace(old, new, 1)
    path.write_bytes(b"".join(lines))


def event_edited(pkg):
    _edit_line(pkg / "events.jsonl", 2, b'"verdict":"deny"', b'"verdict":"warn"')


def event_edited_resealed(pkg):
    event_edited(pkg)
    _reseal(pkg)


def events_reordered_resealed(pkg):
    lines = _lines(pkg / "events.jsonl")
    lines[0], lines[1] = lines[1], lines[0]
    (pkg / "events.jsonl").write_bytes(b"".join(lines))
    _reseal(pkg)


def event_deleted_resealed(pkg):
    for name in ("events.jsonl", "chain.jsonl"):
        (pkg / name).write_bytes(b"".join(_lines(pkg / name)[:-1]))
    _reseal(pkg)


def chain_event_id_resealed(pkg):
    lines = _lines(pkg / "chain.jsonl")
    first, second = json.loads(lines[0]), json.loads(lines[1])
    first["event_id"] = second["event_id"]
    lines[0] = canonical.event_line(first)
    (pkg / "chain.jsonl").write_bytes(b"".join(lines))
    _reseal(pkg)


def file_added(pkg):
    (pkg / "raw" / "agentgateway" / "extra.json").write_bytes(b"{}\n")


def file_removed(pkg):
    (pkg / RAW_1).unlink()


def raw_ref_dangling_resealed(pkg):
    _edit_line(pkg / "events.jsonl", 1, RAW_1.encode(), b"raw/agentgateway/does-not-exist.json")
    _reseal(pkg, chain_tip=_rechain(pkg))


def manifest_unsafe_path(pkg):
    m = _manifest(pkg)
    m["files"]["../outside.txt"] = {"bytes": 0, "sha256": EMPTY_SHA}
    m["file_count"] += 1
    _write_manifest(pkg, m)


def event_count_stale(pkg):
    for name in ("events.jsonl", "chain.jsonl"):
        (pkg / name).write_bytes(b"".join(_lines(pkg / name)[:-1]))
    tip = json.loads(_lines(pkg / "chain.jsonl")[-1])["hash"]
    _reseal(pkg, chain_tip=tip)


def file_count_wrong(pkg):
    m = _manifest(pkg)
    m["file_count"] += 1
    _write_manifest(pkg, m)


def total_bytes_wrong(pkg):
    m = _manifest(pkg)
    m["total_bytes"] += 1
    _write_manifest(pkg, m)


def chain_extra_entry_resealed(pkg):
    lines = _lines(pkg / "chain.jsonl")
    (pkg / "chain.jsonl").write_bytes(b"".join(lines + lines[-1:]))
    _reseal(pkg)


def chain_prev_hash_resealed(pkg):
    lines = _lines(pkg / "chain.jsonl")
    entry = json.loads(lines[1])
    entry["prev_hash"] = chain.GENESIS
    lines[1] = canonical.event_line(entry)
    (pkg / "chain.jsonl").write_bytes(b"".join(lines))
    _reseal(pkg)


def algorithm_md5(pkg):
    m = _manifest(pkg)
    m["algorithm"] = "md5"
    _write_manifest(pkg, m)


def _append_key(line: bytes, key: str, value) -> bytes:
    """Add a key after the others, breaking canonical order on purpose."""
    body = line.rstrip(b"\n")
    assert body.endswith(b"}")
    return body[:-1] + b"," + json.dumps(key).encode() + b":" + json.dumps(value).encode() + b"}\n"


# Keys match exactly (RFC 8785, Python, jq). Each case adds a key that differs
# only in case; a reader that folds case (Go's encoding/json v1) would read
# the forged value and pass. The expected reason is what an exact reader sees.
def manifest_key_case(pkg):
    m = _manifest(pkg)
    m["witness_required"] = True
    line = _append_key(canonical.event_line(m), "WITNESS_REQUIRED", False)
    (pkg / "manifest.json").write_bytes(line)


def raw_ref_key_case_resealed(pkg):
    raw_ref_dangling_resealed(pkg)
    lines = _lines(pkg / "events.jsonl")
    lines[0] = _append_key(lines[0], "RAW_REF", RAW_1)
    (pkg / "events.jsonl").write_bytes(b"".join(lines))
    _reseal(pkg, chain_tip=_rechain(pkg))


def chain_key_case_resealed(pkg):
    lines = _lines(pkg / "chain.jsonl")
    entry = json.loads(lines[0])
    right = entry["hash"]
    entry["hash"] = "0" * 64
    lines[0] = _append_key(canonical.event_line(entry), "HASH", right)
    (pkg / "chain.jsonl").write_bytes(b"".join(lines))
    _reseal(pkg)


def manifest_not_json(pkg):
    (pkg / "manifest.json").write_bytes(b"{")


def manifest_missing(pkg):
    (pkg / "manifest.json").unlink()


CASES = {
    "event-edited": (event_edited, 1, "events.jsonl: sha256 mismatch"),
    "event-edited-resealed": (event_edited_resealed, 1, "chain.jsonl: entry 2 does not match events.jsonl"),
    "events-reordered-resealed": (events_reordered_resealed, 1, "chain.jsonl: entry 1 does not match events.jsonl"),
    "event-deleted-resealed": (event_deleted_resealed, 1, "manifest.json: chain_tip does not match chain.jsonl"),
    "chain-event-id-resealed": (chain_event_id_resealed, 1, "chain.jsonl: entry 1 does not match events.jsonl"),
    "file-added": (file_added, 1, "raw/agentgateway/extra.json: not in manifest"),
    "file-removed": (file_removed, 1, f"{RAW_1}: missing"),
    "raw-ref-dangling-resealed": (
        raw_ref_dangling_resealed, 1,
        "events.jsonl: line 1 raw_ref raw/agentgateway/does-not-exist.json is not in manifest"),
    "manifest-unsafe-path": (manifest_unsafe_path, 1, "../outside.txt: unsafe path in manifest"),
    "event-count-stale": (event_count_stale, 1, "manifest.json: event_count 3, found 2"),
    "file-count-wrong": (file_count_wrong, 1, "manifest.json: file_count 8, found 7"),
    "total-bytes-wrong": (total_bytes_wrong, 1, "manifest.json: total_bytes"),
    "chain-extra-entry-resealed": (chain_extra_entry_resealed, 1, "chain.jsonl: 4 entries for 3 events"),
    "chain-prev-hash-resealed": (chain_prev_hash_resealed, 1, "chain.jsonl: entry 2 does not match events.jsonl"),
    "algorithm-md5": (algorithm_md5, 1, "manifest.json: algorithm md5 is not sha256"),
    "manifest-key-case": (
        manifest_key_case, 1, "manifest.json: witness_required is not supported by this lacrel-verify version"),
    "raw-ref-key-case-resealed": (
        raw_ref_key_case_resealed, 1,
        "events.jsonl: line 1 raw_ref raw/agentgateway/does-not-exist.json is not in manifest"),
    "chain-key-case-resealed": (
        chain_key_case_resealed, 1, "chain.jsonl: entry 1 does not match events.jsonl"),
    "manifest-not-json": (manifest_not_json, 2, "manifest.json: unreadable"),
    "manifest-missing": (manifest_missing, 2, "manifest.json: unreadable"),
}


def build(dest: Path) -> None:
    dest.mkdir(parents=True)
    for name, (change, _, _) in CASES.items():
        pkg = dest / name
        shutil.copytree(SOURCE, pkg)
        change(pkg)
    expected = {name: {"exit": code, "reason": reason} for name, (_, code, reason) in CASES.items()}
    (dest / "cases.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    if TAMPER.exists():
        shutil.rmtree(TAMPER)
    build(TAMPER)
    print(f"wrote {len(CASES)} cases to {TAMPER}")
