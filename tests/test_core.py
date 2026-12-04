"""Canonical JSON, event schema, chain: the integrity pins from the spec."""
import json
import hashlib
from pathlib import Path

import pytest

from lacrel import canonical, chain
from lacrel.errors import EvidenceError
from lacrel.schema import Event
from helpers import replay

M0 = Path(__file__).parent / "fixtures" / "m0"


def test_canonical_sorts_keys_no_whitespace_newline_terminated():
    assert canonical.line({"b": 1, "a": "é"}) == '{"a":"é","b":1}\n'.encode()


def test_event_lines_reject_floats():
    with pytest.raises(EvidenceError, match="float"):
        canonical.event_line({"a": 1.5})


def test_event_lines_reject_ints_outside_ijson_range():
    with pytest.raises(EvidenceError, match="2\\^53"):
        canonical.event_line({"a": 2**53})


def test_m0_event_lines_are_already_canonical():
    for raw in (M0 / "events.jsonl").read_bytes().splitlines(keepends=True):
        event = Event.from_line(raw)
        assert canonical.event_line(event.model_dump()) == raw


def test_schema_rejects_extra_and_bad_fields():
    good = Event.from_line((M0 / "events.jsonl").read_bytes().splitlines()[0]).model_dump()
    with pytest.raises(EvidenceError):
        Event.model_validate({**good, "extra": "x"})
    with pytest.raises(EvidenceError):
        Event.model_validate({**good, "verdict": "maybe"})
    with pytest.raises(EvidenceError):
        Event.model_validate({**good, "recorded_at": "2026-11-09T14:15:00.123Z"})
    with pytest.raises(EvidenceError):
        Event.model_validate({**good, "raw_ref": "../escape.json"})


def test_chain_reproduces_m0_byte_for_byte():
    lines = (M0 / "events.jsonl").read_bytes().splitlines(keepends=True)
    entries, tip = chain.build(lines)
    assert b"".join(entries) == (M0 / "chain.jsonl").read_bytes()
    assert tip.startswith("e6e1b968")


def test_chain_genesis():
    assert chain.GENESIS == hashlib.sha256(b"agent-evidence-v0").hexdigest()


def test_chain_replay_detects_edit():
    lines = (M0 / "events.jsonl").read_bytes().splitlines(keepends=True)
    entries, _ = chain.build(lines)
    assert replay(lines, entries) is None
    edited = [lines[0].replace(b"14:15:00", b"14:15:01")] + lines[1:]
    assert replay(edited, entries) == 1


def _event(**kw):
    base = dict(event_id="01a214e0-9e23-7080-8413-8bc2f9aa7134", recorded_at="2026-11-25T22:43:14Z",
                source="agentgateway", run_id="r", actor="north", action="model call", target="",
                input_digest="", output_digest="", verdict="deny", policy_ref="",
                raw_ref="raw/agentgateway/x.json")
    return Event.model_validate(base | kw)


def test_agentgateway_event_with_empty_digests_is_valid():
    assert _event().input_digest == ""


@pytest.mark.parametrize("bad", ["abc", "A" * 64, " " * 64])
def test_digest_must_be_empty_or_hex64(bad):
    with pytest.raises(EvidenceError):
        _event(input_digest=bad)


def test_trace_models_skip_empty_targets(tmp_path):
    from lacrel import trace
    e1 = _event(target="")
    e2 = _event(event_id="01a214e0-9e27-71de-bef2-8173bc875566", target="north-model")
    (tmp_path / e1.raw_ref).parent.mkdir(parents=True)
    (tmp_path / e1.raw_ref).write_bytes(b"{}\n")
    trace.write(tmp_path, [e1, e2], "fictional-demo")
    record = json.loads((tmp_path / "raw/trace/r.json").read_bytes())
    assert record["models"] == ["north-model"]


def test_installed_version_is_the_package_version():
    from importlib.metadata import version

    import lacrel
    assert version("lacrel") == lacrel.__version__
