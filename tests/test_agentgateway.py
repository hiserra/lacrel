"""agentgateway request_logs rows -> event + scrubbed, allowlisted raw record."""
import copy
import json
import uuid
from pathlib import Path

import pytest

from lacrel.collectors import agentgateway as agw
from lacrel.errors import EvidenceError
from lacrel.scrub import Scrubber
from gateway_db import make_db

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


# ---------------------------------------------------------------- read_db

def read(db, tenant, **kw):
    """(pairs, payload_rows); the cursor is tested through the CLI."""
    return agw.read_db(db, Scrubber.default(), tenant, **kw)[:2]


def ids(pairs):
    return {e.event_id for e, _ in pairs}


def test_partitions_cover_every_row_once(tmp_path):
    db = make_db(tmp_path / "log.db")
    (north, _), (south, _), (anon, _) = read(db, "north"), read(db, "south"), read(db, None)
    assert (len(north), len(south), len(anon)) == (3, 2, 1)
    assert len(ids(north) | ids(south) | ids(anon)) == 6


def test_north_keeps_its_cross_tenant_deny(tmp_path):
    north, _ = read(make_db(tmp_path / "log.db"), "north")
    assert agw.event_id(ROWS[0]["id"]) in ids(north)
    assert any(e.target == "south-model" and e.verdict == "deny" for e, _ in north)


def test_empty_tenant_is_untenanted(tmp_path):
    rows = list(ROWS)
    rows[1] = edited(1, attrs={"lacrel.tenant": ""})
    db = make_db(tmp_path / "log.db", rows)
    assert agw.event_id(ROWS[1]["id"]) in ids(read(db, None)[0])
    assert agw.event_id(ROWS[1]["id"]) not in ids(read(db, "north")[0])


def test_payload_row_rejected_by_default(tmp_path):
    rows = list(ROWS)
    rows[1] = edited(1, has_payload=1)
    db = make_db(tmp_path / "log.db", rows)
    with pytest.raises(EvidenceError, match="has_payload"):
        read(db, "north")
    assert len(read(db, "south")[0]) == 2


def test_payload_row_allowed_gives_same_events(tmp_path):
    rows = list(ROWS)
    rows[1] = ROWS[1] | {"has_payload": 1}
    pairs, count = read(make_db(tmp_path / "a.db", rows), "north", allow_payload_rows=True)
    plain, none = read(make_db(tmp_path / "b.db"), "north")
    assert (count, none) == (1, 0)
    assert [e for e, _ in pairs] == [e for e, _ in plain]
    assert [r["has_payload"] for _, r in pairs] == [0, 1, 0]


def test_payload_table_is_never_read(tmp_path):
    rows = list(ROWS)
    rows[1] = ROWS[1] | {"has_payload": 1}
    db = make_db(tmp_path / "log.db", rows, payloads={ROWS[1]["id"]: "SENTINEL-PAYLOAD-7f3a"})
    pairs, _ = read(db, "north", allow_payload_rows=True)
    assert "SENTINEL-PAYLOAD-7f3a" not in repr(pairs)


def test_db_is_opened_read_only(tmp_path):
    db = make_db(tmp_path / "log.db")
    before = (db.read_bytes(), db.stat().st_mtime_ns)
    read(db, "north")
    assert (db.read_bytes(), db.stat().st_mtime_ns) == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["log.db"]


def test_path_with_uri_characters(tmp_path):
    db = make_db(tmp_path / "a ?#b" / "log.db")
    assert len(read(db, "north")[0]) == 3


def test_missing_table_and_missing_column(tmp_path):
    import sqlite3
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    with pytest.raises(EvidenceError, match="request_logs"):
        read(empty, "north")
    old = tmp_path / "old.db"
    conn = sqlite3.connect(old)
    conn.execute("CREATE TABLE request_logs (id TEXT, attributes_json TEXT)")
    conn.commit()
    conn.close()
    with pytest.raises(EvidenceError, match="has_payload"):
        read(old, "north")


def test_bad_attributes_names_row(tmp_path):
    rows = list(ROWS)
    rows[2] = ROWS[2] | {"attributes_json": "[1]"}
    with pytest.raises(EvidenceError, match=ROWS[2]["id"]):
        read(make_db(tmp_path / "log.db", rows), "south")


@pytest.mark.parametrize("bad", [5, True, ["north"], "  "])
def test_non_string_tenant_is_an_error(tmp_path, bad):
    rows = list(ROWS)
    rows[1] = edited(1, attrs={"lacrel.tenant": bad})
    db = make_db(tmp_path / "log.db", rows)
    for tenant in ("north", "south", None):
        with pytest.raises(EvidenceError, match=ROWS[1]["id"]):
            read(db, tenant)


def test_structured_error_attribute_is_scrubbed():
    _, raw = norm(edited(0, attrs={"error": {"message": "contact a.b@example.org"}}))
    assert raw["attributes"]["error"] == {"message": "contact [REDACTED:email]"}


def test_gen_ai_content_attributes_are_dropped():
    content = {"gen_ai.input.messages": "patient SSN 123-45-6789",
               "gen_ai.output.messages": "reply", "gen_ai.system_instructions": "sys",
               "gen_ai.prompt": "p", "gen_ai.completion": "c"}
    _, raw = norm(edited(1, attrs=content))
    assert not set(content) & set(raw["attributes"])
    assert raw["attributes"]["gen_ai.usage.input_tokens"] == 100
    assert raw["attributes"]["gen_ai.request.model"] == "north-model"


def test_model_names_are_scrubbed_everywhere():
    # The model field is caller text: a refused request still logs it.
    pii = "jane.doe@clinic.example"
    model_attrs = ("lacrel.target", "gen_ai.request.model", "gen_ai.response.model", "agw.ai.original_model")
    event, raw = norm(edited(0, attrs=dict.fromkeys(model_attrs, pii),
                             gen_ai_request_model=pii, gen_ai_response_model=pii))
    assert event.target == "[REDACTED:email]"
    assert pii not in json.dumps(raw)
    assert raw["gen_ai_request_model"] == raw["gen_ai_response_model"] == "[REDACTED:email]"


def test_other_tenants_rows_are_not_held_in_memory(tmp_path):
    # The gateway log only grows. Collecting one tenant must not hold every
    # tenant's rows at once: 20,000 south rows of ~2 KB each are ~40 MB.
    import tracemalloc
    south = next(r for r in ROWS if '"lacrel.tenant":"south"' in r["attributes_json"].replace(" ", ""))
    attrs = agw.parse_attributes(south["attributes_json"]) | {"lacrel.padding": "x" * 2000}
    filler = [south | {"id": str(uuid.uuid4()), "attributes_json": json.dumps(attrs)} for _ in range(20_000)]
    db = make_db(tmp_path / "big.db", [ROWS[1], *filler])
    tracemalloc.start()
    try:
        pairs, _, _ = agw.read_db(db, Scrubber.default(), "north")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(pairs) == 1
    assert peak < 10_000_000, f"peak {peak / 1e6:.0f} MB"


def test_client_header_fields_are_scrubbed():
    # lacrel.run_id and lacrel.request_id come from client headers: caller text.
    _, raw = norm(edited(1, attrs={"lacrel.run_id": "run for jane.doe@clinic.example",
                                   "lacrel.request_id": "ssn 123-45-6789"}))
    event, _ = norm(edited(1, attrs={"lacrel.run_id": "run for jane.doe@clinic.example"}))
    assert event.run_id == "run for [REDACTED:email]"
    assert raw["attributes"]["lacrel.run_id"] == "run for [REDACTED:email]"
    assert raw["attributes"]["lacrel.request_id"] == "ssn [REDACTED:ssn]"


def test_unknown_lacrel_attributes_are_dropped():
    _, raw = norm(edited(1, attrs={"lacrel.note": "free text"}))
    assert "lacrel.note" not in raw["attributes"]
    assert raw["attributes"]["lacrel.tenant"] == "north"
