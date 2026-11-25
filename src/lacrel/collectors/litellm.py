"""LiteLLM collector: StandardLoggingPayload JSONL -> (Event, raw record).

Field choices are pinned in the M1 plan (checked against litellm 1.110.2).
Raw records keep an allowlist of fields; everything else is dropped, so new
upstream fields never leak into a package by default.
"""
import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

from .. import canonical
from ..errors import EvidenceError
from ..schema import Event
from ..scrub import Scrubber

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/hiserra/lacrel")

KEEP = (
    "id", "litellm_call_id", "trace_id", "session_id", "call_type", "status",
    "status_fields", "startTime", "endTime", "model", "model_group", "model_id",
    "custom_llm_provider", "end_user", "messages", "response", "error_information",
    "guardrail_information", "prompt_tokens", "completion_tokens", "total_tokens",
    "response_cost", "cache_hit", "stream", "request_tags",
)
KEEP_METADATA = (
    "user_api_key_hash", "user_api_key_alias", "user_api_key_team_id",
    "user_api_key_team_alias", "user_api_key_org_id", "user_api_key_end_user_id",
    "user_api_key_request_route", "applied_guardrails",
)
KEEP_ERROR = ("error_code", "error_class", "llm_provider", "error_message",
              "error_rate_limit_category")
# Guardrail entries can carry the prompt (guardrail_request) and matched text
# (match_details, classification), so they get their own allowlist.
KEEP_GUARDRAIL = (
    "guardrail_name", "guardrail_provider", "guardrail_mode", "guardrail_status",
    "guardrail_id", "policy_template", "detection_method", "masked_entity_count",
    "start_time", "end_time", "duration",
)
# guardrail_response is free text or a dict for most providers; keep only
# a plain action word.
GUARDRAIL_ACTIONS = frozenset({"allow", "block", "deny", "flag", "mask", "redact"})
# Identifiers are never rewritten by the scrubber.
NO_SCRUB = frozenset({"id", "litellm_call_id", "trace_id", "session_id", "user_api_key_hash", "model_id"})


def event_id(call_id: str) -> str:
    return str(uuid.uuid5(NAMESPACE, "litellm:" + call_id))


def _pick(obj, keys):
    return {k: obj[k] for k in keys if k in obj}


def _digest(obj) -> str:
    return hashlib.sha256(canonical.dumps(obj)).hexdigest()


def _recorded_at(value) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceError(f"startTime must be epoch seconds, got {value!r}")
    return datetime.fromtimestamp(int(value), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _guardrail(entry):
    kept = _pick(entry, KEEP_GUARDRAIL) if isinstance(entry, dict) else {}
    if isinstance(entry, dict) and entry.get("guardrail_response") in GUARDRAIL_ACTIONS:
        kept["guardrail_response"] = entry["guardrail_response"]
    return kept


def _blocking_guardrail(raw) -> str | None:
    """Name of the guardrail that blocked the call, or None."""
    # `status` is the LLM API outcome only. A guardrail block raises, so it
    # always arrives as a failure; "guardrail_intervened" on a success means
    # content was modified and passed through, which is an allow.
    if raw.get("status") == "success":
        return None
    if (raw.get("status_fields") or {}).get("guardrail_status") != "guardrail_intervened":
        return None
    for entry in raw.get("guardrail_information") or []:
        if entry.get("guardrail_status") == "guardrail_intervened":
            return entry.get("guardrail_name") or ""
    return ""


def _verdict(raw) -> str:
    if raw.get("status") == "success":
        return "allow"
    if _blocking_guardrail(raw) is not None:
        return "deny"
    err = raw.get("error_information") or {}
    code = str(err.get("error_code") or "")
    # Only the proxy's own refusals are policy denials. Provider errors carry
    # llm_provider (an expired vendor key is a 401 from "openai"); the proxy's
    # auth errors are ProxyException, which has none. Rate limits say their
    # source in error_rate_limit_category (vendor_* or litellm_*).
    if code in ("401", "403") and not err.get("llm_provider"):
        return "deny"
    if code == "429" and str(err.get("error_rate_limit_category") or "").startswith("litellm_"):
        return "deny"
    return "n/a"


def _policy_ref(raw, alias) -> str:
    guardrail = _blocking_guardrail(raw)
    if guardrail:
        return f"litellm-guardrail:{guardrail}"
    return f"litellm-key:{alias}" if alias else ""


def normalize(payload: dict, scrubber: Scrubber, digest_only: bool = False) -> tuple[Event, dict]:
    call_id = payload.get("litellm_call_id")
    if not isinstance(call_id, str) or not call_id:
        raise EvidenceError("payload has no litellm_call_id")
    raw = _pick(payload, KEEP)
    raw["metadata"] = _pick(payload.get("metadata") or {}, KEEP_METADATA)
    if isinstance(raw.get("error_information"), dict):
        raw["error_information"] = _pick(raw["error_information"], KEEP_ERROR)
    if isinstance(raw.get("guardrail_information"), list):
        raw["guardrail_information"] = [_guardrail(e) for e in raw["guardrail_information"]]
    elif "guardrail_information" in raw:
        raw["guardrail_information"] = None
    if raw.get("messages") is None:
        raw["messages"] = []
    if not isinstance(raw.get("response"), (dict, list)):
        raw["response"] = {}
    raw = scrubber.walk(raw, NO_SCRUB)

    md = raw["metadata"]
    eid = event_id(call_id)
    alias = md.get("user_api_key_alias")
    event = Event.model_validate({
        "event_id": eid,
        "recorded_at": _recorded_at(raw.get("startTime")),
        "source": "litellm",
        "run_id": raw.get("session_id") or raw.get("trace_id") or call_id,
        "actor": alias or md.get("user_api_key_team_alias") or raw.get("end_user") or "unknown",
        "action": "model call",
        "target": raw.get("model_group") or raw.get("model") or "unknown",
        "input_digest": _digest(raw["messages"]),
        "output_digest": _digest(raw["response"]),
        "verdict": _verdict(raw),
        "policy_ref": _policy_ref(raw, alias),
        "raw_ref": f"raw/litellm/{eid}.json",
    })
    if digest_only:
        raw["messages"] = {"sha256": event.input_digest}
        raw["response"] = {"sha256": event.output_digest}
    return event, raw


def read_log(path: Path, scrubber: Scrubber, digest_only: bool = False) -> list[tuple[Event, dict]]:
    """Parse and normalize every line. Nothing is written here."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise EvidenceError(f"cannot read {path}: {exc}") from exc
    pairs = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
            if not isinstance(payload, dict):
                raise EvidenceError("not a JSON object")
            pairs.append(normalize(payload, scrubber, digest_only))
        except (ValueError, EvidenceError) as exc:
            raise EvidenceError(f"{path} line {n}: {exc}") from exc
    return pairs
