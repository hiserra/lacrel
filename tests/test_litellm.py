"""LiteLLM StandardLoggingPayload -> event + scrubbed raw record."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

from lacrel import canonical
from lacrel.collectors import litellm
from lacrel.errors import EvidenceError
from lacrel.scrub import Scrubber

FIXTURE = Path(__file__).parent / "fixtures" / "litellm" / "standard_logging.jsonl"
PAYLOADS = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]


def norm(payload, **kw):
    return litellm.normalize(payload, Scrubber.default(), **kw)


def test_event_fields_from_success_payload():
    event, raw = norm(PAYLOADS[0])
    assert event.event_id == litellm.event_id("5e1f0000-0000-4000-8000-000000000001")
    assert event.recorded_at == "2026-11-09T14:15:00Z"
    assert event.source == "litellm"
    assert event.run_id == "r1-20261109"
    assert event.actor == "north-claims-key"
    assert event.action == "model call"
    assert event.target == "gpt-4o-mini"
    assert event.verdict == "allow"
    assert event.policy_ref == "litellm-key:north-claims-key"
    assert event.raw_ref == f"raw/litellm/{event.event_id}.json"
    assert event.input_digest == hashlib.sha256(canonical.dumps(raw["messages"])).hexdigest()
    assert event.output_digest == hashlib.sha256(canonical.dumps(raw["response"])).hexdigest()


def test_event_id_is_stable_uuid5():
    assert litellm.event_id("x") == litellm.event_id("x")
    assert litellm.event_id("x") != litellm.event_id("y")
    assert norm(PAYLOADS[0])[0].event_id == norm(copy.deepcopy(PAYLOADS[0]))[0].event_id


@pytest.mark.parametrize("index, verdict", [
    (0, "allow"), (3, "deny"), (4, "deny"), (5, "deny"), (6, "n/a"),
])
def test_verdicts(index, verdict):
    assert norm(PAYLOADS[index])[0].verdict == verdict


def test_guardrail_block_is_a_failed_call_and_a_deny():
    assert PAYLOADS[3]["status"] == "failure"
    event, _ = norm(PAYLOADS[3])
    assert event.verdict == "deny"
    assert event.policy_ref == "litellm-guardrail:fictional-phi-guard"


@pytest.mark.parametrize("code", ["401", "403"])
def test_provider_auth_error_is_not_a_deny(code):
    # An expired vendor key: the provider refused, not our policy.
    p = copy.deepcopy(PAYLOADS[4])
    p["error_information"].update(error_code=code, llm_provider="openai",
                                  error_class="AuthenticationError")
    assert norm(p)[0].verdict == "n/a"


def test_vendor_rate_limit_is_not_a_deny():
    p = copy.deepcopy(PAYLOADS[5])
    p["error_information"]["error_rate_limit_category"] = "vendor_rate_limit"
    assert norm(p)[0].verdict == "n/a"


def test_guardrail_entries_keep_only_allowlisted_fields():
    for digest_only in (False, True):
        _, raw = norm(PAYLOADS[3], digest_only=digest_only)
        text = canonical.dumps(raw).decode()
        assert "Rosa Vance" not in text and "1961-04-02" not in text
        assert "request blocked" not in text.split('"error_information"')[0]
        [entry] = raw["guardrail_information"]
        assert entry == {"guardrail_mode": "pre_call", "guardrail_name": "fictional-phi-guard",
                         "guardrail_status": "guardrail_intervened"}
    [mask] = norm(PAYLOADS[1])[1]["guardrail_information"]
    assert mask["guardrail_response"] == "mask"
    assert mask["masked_entity_count"] == {"EMAIL_ADDRESS": 1, "US_SSN": 1}


def test_guardrail_mask_passes_through_as_allow():
    assert PAYLOADS[1]["guardrail_information"][0]["guardrail_response"] == "mask"
    assert norm(PAYLOADS[1])[0].verdict == "allow"


def test_intervened_on_a_successful_call_is_not_a_deny():
    p = copy.deepcopy(PAYLOADS[0])
    p["status_fields"]["guardrail_status"] = "guardrail_intervened"
    assert norm(p)[0].verdict == "allow"


def test_guardrail_failure_to_respond_is_not_a_deny():
    p = copy.deepcopy(PAYLOADS[6])
    p["status_fields"]["guardrail_status"] = "guardrail_failed_to_respond"
    assert norm(p)[0].verdict == "n/a"


def test_run_id_prefers_session_id():
    p = copy.deepcopy(PAYLOADS[0])
    p["session_id"] = "sess-1"
    assert norm(p)[0].run_id == "sess-1"


def test_actor_and_target_fallbacks():
    p = copy.deepcopy(PAYLOADS[0])
    p["metadata"]["user_api_key_alias"] = None
    p["model_group"] = "claims-model"
    event, _ = norm(p)
    assert event.actor == "north"  # team alias
    assert event.policy_ref == ""
    assert event.target == "claims-model"
    p["metadata"]["user_api_key_team_alias"] = None
    assert norm(p)[0].actor == "unknown"


def test_raw_record_drops_sensitive_and_unlisted_fields():
    _, raw = norm(PAYLOADS[6])
    assert "requester_ip_address" not in raw
    assert "user_agent" not in raw
    assert "hidden_params" not in raw
    assert "user_api_key_user_email" not in raw["metadata"]
    assert "traceback" not in raw["error_information"]
    assert raw["error_information"]["error_code"] == "500"
    assert norm(PAYLOADS[5])[1]["error_information"]["error_rate_limit_category"] == "litellm_rate_limit"


def test_scrub_happens_before_digest_and_write():
    event, raw = norm(PAYLOADS[1])
    text = raw["messages"][0]["content"]
    assert "123-45-6789" not in text and "ft0447@example.com" not in text
    assert "[REDACTED:ssn]" in text and "[REDACTED:email]" in text
    assert event.input_digest == hashlib.sha256(canonical.dumps(raw["messages"])).hexdigest()


def test_digest_only_mode_keeps_same_event():
    full_event, _ = norm(PAYLOADS[1])
    event, raw = norm(PAYLOADS[1], digest_only=True)
    assert event == full_event
    assert raw["messages"] == {"sha256": event.input_digest}
    assert raw["response"] == {"sha256": event.output_digest}


def test_missing_call_id_is_an_error():
    p = copy.deepcopy(PAYLOADS[0])
    del p["litellm_call_id"]
    with pytest.raises(EvidenceError, match="litellm_call_id"):
        norm(p)


def test_raw_bytes_are_canonical():
    _, raw = norm(PAYLOADS[0])
    data = canonical.line(raw)
    assert data == canonical.line(json.loads(data))


def test_unrepresentable_numbers_are_a_clean_error():
    p = copy.deepcopy(PAYLOADS[0])
    p["response_cost"] = float("nan")
    with pytest.raises(EvidenceError):
        canonical.line(norm(p)[1])
