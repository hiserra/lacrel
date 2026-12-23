"""Shared tamper fixtures: broken copies of a golden package that every
verifier must reject (tests/tamper/cases.json says how)."""
import json
from pathlib import Path

import make_tamper
from helpers import manifest_problems

TAMPER = Path(__file__).parent / "tamper"


def tree_bytes(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file()}


def test_tamper_fixtures_are_current(tmp_path):
    make_tamper.build(tmp_path / "tamper")
    assert tree_bytes(tmp_path / "tamper") == tree_bytes(TAMPER)


def test_every_case_has_a_folder_and_an_expectation():
    cases = json.loads((TAMPER / "cases.json").read_text())
    assert sorted(cases) == sorted(p.name for p in TAMPER.iterdir() if p.is_dir())
    assert all(c["exit"] in (1, 2) and c["reason"] for c in cases.values())


def test_resealed_cases_pass_the_manifest_check():
    # Proves the reseal worked, so the failure must come from the chain or refs.
    for case in ("event-edited-resealed", "events-reordered-resealed",
                 "chain-event-id-resealed", "raw-ref-dangling-resealed",
                 "chain-extra-entry-resealed", "chain-prev-hash-resealed",
                 "raw-ref-key-case-resealed", "chain-key-case-resealed"):
        assert manifest_problems(TAMPER / case) == []
