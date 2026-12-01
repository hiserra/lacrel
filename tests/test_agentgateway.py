"""agentgateway request_logs rows -> event + scrubbed, allowlisted raw record."""
import copy
import json
import uuid
from pathlib import Path

import pytest

from lacrel.collectors import agentgateway as agw
from lacrel.errors import EvidenceError
from lacrel.scrub import Scrubber

FIXTURE = Path(__file__).parent / "fixtures" / "agentgateway" / "request_logs.jsonl"
ROWS = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]
NORTH_RUN = "lacrel-val-run-fa15a282-b47a-4c04-8e92-bd3f928fc82d"
SOUTH_RUN = "lacrel-val-run-23cb7d43-cee1-4718-b852-5af0a11387b7"
ANON_RUN = "lacrel-val-run-1d95f0d1-8fef-4b0e-853f-b2088fd25de8"


def norm(row):
    return agw.normalize(row, agw.parse_attributes(row["attributes_json"]), Scrubber.default())


def edited(i, attrs=None, drop=(), **cols):
    """Copy of fixture row i with columns and attributes changed (attributes de-duplicated)."""
    row = copy.deepcopy(ROWS[i]) | cols
    a = agw.parse_attributes(row["attributes_json"]) | (attrs or {})
    for k in drop:
        a.pop(k, None)
    row["attributes_json"] = json.dumps(a)
    return row


@pytest.mark.parametrize("i, verdict, actor, target, policy_ref, run_id", [
    (0, "deny", "north", "south-model", "agentgateway:DirectResponse:model_not_allowed", NORTH_RUN),
    (1, "allow", "north", "north-model", "agentgateway-key:north", NORTH_RUN),
    (2, "deny", "north", "", "agentgateway:RateLimit", NORTH_RUN),
    (3, "allow", "south", "south-model", "agentgateway-key:south", SOUTH_RUN),
    (4, "deny", "south", "", "agentgateway:RateLimit:budget_exceeded", SOUTH_RUN),
    (5, "deny", "unknown", "", "agentgateway:APIKeyAuth", ANON_RUN),
])
def test_fixture_rows_map_per_table(i, verdict, actor, target, policy_ref, run_id):
    event, _ = norm(ROWS[i])
    assert (event.verdict, event.actor, event.target, event.policy_ref, event.run_id) == (
        verdict, actor, target, policy_ref, run_id)
    assert event.source == "agentgateway"
    assert event.action == "model call"
    assert event.input_digest == event.output_digest == ""
    assert event.event_id == agw.event_id(ROWS[i]["id"])
    assert event.raw_ref == f"raw/agentgateway/{event.event_id}.json"


def test_event_id_is_uuid5_of_row_id():
    ns = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/hiserra/lacrel")
    rid = "01a214e0-9e23-7080-8413-8bc2f9aa7134"
    assert agw.event_id(rid) == str(uuid.uuid5(ns, "agentgateway:" + rid))


def test_recorded_at_is_utc_seconds():
    assert norm(ROWS[0])[0].recorded_at == "2026-11-25T22:43:14Z"
    assert norm(edited(0, started_at="2026-11-25T17:43:14.9-05:00"))[0].recorded_at == "2026-11-25T22:43:14Z"


def test_started_at_without_offset_is_an_error():
    with pytest.raises(EvidenceError, match=ROWS[0]["id"]):
        norm(edited(0, started_at="2026-11-25T22:43:14"))


def test_run_id_fallbacks():
    assert norm(edited(1, drop=["lacrel.run_id"], trace_id="t1"))[0].run_id == "t1"
    event, _ = norm(edited(1, drop=["lacrel.run_id"]))
    assert event.run_id == event.event_id
    event, _ = norm(edited(1, attrs={"lacrel.run_id": ""}))
    assert event.run_id == event.event_id


def test_upstream_5xx_is_na():
    event, _ = norm(edited(1, http_status=502))
    assert event.verdict == "n/a"
    assert event.policy_ref == "agentgateway-key:north"


def test_403_without_denial_is_na():
    assert norm(edited(0, drop=["lacrel.denial"]))[0].verdict == "n/a"


def test_raw_keeps_allowlist_only():
    _, raw = norm(ROWS[0])
    assert set(raw) == set(agw.KEEP_COLUMNS) | {"attributes"}
    for gone in ("src.addr", "http.host", "user_agent.name", "connection.id", "request.id",
                 "agentgateway.user", "duration", "http.version"):
        assert gone not in raw["attributes"]
    assert raw["attributes"]["lacrel.request_id"] == "e8fbb891-181d-4429-820d-e1a59a72a6a3"
    assert raw["attributes"]["reason"] == "DirectResponse"
    assert raw["attributes"]["http.status"] == 403


def test_identical_duplicate_keys_accepted():
    assert agw.parse_attributes('{"a":1,"a":1}') == {"a": 1}


def test_conflicting_duplicate_keys_rejected():
    with pytest.raises(EvidenceError, match="lacrel.tenant"):
        agw.parse_attributes('{"lacrel.tenant":"north","lacrel.tenant":"south"}')


@pytest.mark.parametrize("text", ["[1]", "not json"])
def test_attributes_must_be_a_json_object(text):
    with pytest.raises(EvidenceError):
        agw.parse_attributes(text)


def test_tenant_of():
    assert agw.tenant_of({"lacrel.tenant": "north"}) == "north"
    assert agw.tenant_of({}) is None
    assert agw.tenant_of({"lacrel.tenant": ""}) is None


def test_scrubs_error_and_lacrel_text():
    event, raw = norm(edited(0, attrs={"lacrel.target": "a.b@example.org"}, error="call 512-555-0100"))
    assert event.target == "[REDACTED:email]"
    assert raw["error"] == "call [REDACTED:phone]"
    assert raw["attributes"]["lacrel.target"] == "[REDACTED:email]"
    event, raw = norm(edited(0, attrs={"lacrel.denial": "x@y.com"}))
    assert event.policy_ref == "agentgateway:DirectResponse:[REDACTED:email]"
