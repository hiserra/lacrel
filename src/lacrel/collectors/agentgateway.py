"""agentgateway collector: SQLite request_logs rows -> (Event, raw record).

Field choices are pinned in the M1 plan (checked against agentgateway v1.7.0).
Raw records keep an allowlist of columns and attributes; everything else is
dropped, so new upstream fields never leak into a package by default.
"""
import json
import uuid
from datetime import UTC, datetime

from ..errors import EvidenceError
from ..schema import Event
from ..scrub import Scrubber

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/hiserra/lacrel")

KEEP_COLUMNS = (
    "id", "started_at", "completed_at", "duration_ms", "trace_id", "span_id",
    "http_status", "error", "gen_ai_operation_name", "gen_ai_provider_name",
    "gen_ai_request_model", "gen_ai_response_model", "input_tokens", "output_tokens",
    "total_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
    "reasoning_tokens", "agentgateway_user", "agentgateway_group", "has_payload",
)
KEEP_ATTRS = frozenset({
    "gateway", "listener", "route", "endpoint", "protocol", "http.method", "http.path",
    "http.status", "reason", "error", "agw.ai.original_model", "agw.api_key.name",
})
KEEP_ATTR_PREFIXES = ("gen_ai.", "lacrel.")
# The strings that can carry caller text; identifiers are never rewritten.
SCRUB_ATTRS = ("error", "lacrel.target", "lacrel.denial")


def event_id(row_id: str) -> str:
    return str(uuid.uuid5(NAMESPACE, "agentgateway:" + row_id))


def _no_conflicts(pairs):
    out = {}
    for k, v in pairs:
        if k in out and out[k] != v:
            raise EvidenceError(f"attribute {k!r} logged twice with different values")
        out[k] = v
    return out


def parse_attributes(text: str) -> dict:
    """attributes_json as a dict. Identical duplicate keys are fine; conflicting ones are not."""
    try:
        attrs = json.loads(text, object_pairs_hook=_no_conflicts)
    except (TypeError, ValueError) as exc:
        raise EvidenceError(f"attributes_json is not JSON: {exc}") from exc
    if not isinstance(attrs, dict):
        raise EvidenceError("attributes_json is not a JSON object")
    return attrs


def tenant_of(attrs: dict) -> str | None:
    return attrs.get("lacrel.tenant") or None


def _recorded_at(value) -> str:
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise EvidenceError(f"started_at {value!r} is not an RFC 3339 time") from None
    if when.tzinfo is None:
        raise EvidenceError(f"started_at {value!r} has no UTC offset")
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _verdict(status, reason, denial) -> str:
    if isinstance(status, int) and 200 <= status < 300:
        return "allow"
    if reason in ("APIKeyAuth", "RateLimit"):
        return "deny"
    if status == 403 and denial:
        return "deny"
    return "n/a"  # an upstream engine error, not a policy decision


def normalize(row: dict, attrs: dict, scrubber: Scrubber) -> tuple[Event, dict]:
    try:
        return _normalize(row, attrs, scrubber)
    except EvidenceError as exc:
        raise EvidenceError(f"row {row.get('id')}: {exc}") from exc


def _normalize(row, attrs, scrubber):
    row_id = row.get("id")
    if not isinstance(row_id, str) or not row_id:
        raise EvidenceError("row has no id")
    kept = {k: v for k, v in attrs.items() if k in KEEP_ATTRS or k.startswith(KEEP_ATTR_PREFIXES)}
    for k in SCRUB_ATTRS:
        if isinstance(kept.get(k), str):
            kept[k] = scrubber.text(kept[k])
    raw = {c: row.get(c) for c in KEEP_COLUMNS} | {"attributes": kept}
    if isinstance(raw["error"], str):
        raw["error"] = scrubber.text(raw["error"])

    eid = event_id(row_id)
    actor = row.get("agentgateway_user") or kept.get("agw.api_key.name") or "unknown"
    reason, denial = kept.get("reason"), kept.get("lacrel.denial") or ""
    verdict = _verdict(row.get("http_status"), reason, denial)
    if verdict == "deny":
        policy_ref = f"agentgateway:{reason or ''}" + (f":{denial}" if denial else "")
    else:
        policy_ref = f"agentgateway-key:{actor}" if actor != "unknown" else ""
    event = Event.model_validate({
        "event_id": eid,
        "recorded_at": _recorded_at(row.get("started_at")),
        "source": "agentgateway",
        "run_id": kept.get("lacrel.run_id") or row.get("trace_id") or eid,
        "actor": actor,
        "action": "model call",
        "target": row.get("gen_ai_request_model") or kept.get("lacrel.target") or "",
        "input_digest": "",
        "output_digest": "",
        "verdict": verdict,
        "policy_ref": policy_ref,
        "raw_ref": f"raw/agentgateway/{eid}.json",
    })
    return event, raw
