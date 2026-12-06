"""agentgateway collector: SQLite request_logs rows -> (Event, raw record).

Field choices are pinned in the M1 plan (checked against agentgateway v1.7.0).
Raw records keep an allowlist of columns and attributes; everything else is
dropped, so new upstream fields never leak into a package by default.
"""
import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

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
    # gen_ai.* by name, never by prefix: the OpenTelemetry GenAI conventions also
    # define content keys (gen_ai.input.messages, gen_ai.output.messages, ...).
    "gen_ai.operation.name", "gen_ai.provider.name", "gen_ai.request.model",
    "gen_ai.response.model", "gen_ai.request.max_tokens", "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    # The fields examples/agentgateway/lacrel-logging.yaml adds, by name too.
    "lacrel.actor", "lacrel.tenant", "lacrel.target", "lacrel.denial",
    "lacrel.run_id", "lacrel.request_id",
})
# The strings that can carry caller text. A model name is caller text (the
# gateway logs it even when it refuses it), and so are the run and request
# IDs, which come from client headers. Only the tenant, which partitions
# stores, comes from the operator's key metadata and is never rewritten.
SCRUB_ATTRS = ("error", "lacrel.target", "lacrel.denial", "lacrel.actor",
               "lacrel.run_id", "lacrel.request_id", "gen_ai.request.model",
               "gen_ai.response.model", "agw.ai.original_model")
SCRUB_COLUMNS = ("error", "gen_ai_request_model", "gen_ai_response_model")


# A row is written when its call completes, so a long call can land after
# shorter, later ones. A re-collect re-reads this much before its cursor;
# duplicates are skipped by the store. shortcut: a row written more than this
# long after it completed is missed until the cursor file is deleted.
LOOKBACK = timedelta(hours=1)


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
    """The row's tenant; None when lacrel.tenant is missing or empty.

    Any other non-string or blank value is an error: such a row would match
    no --tenant and not --untenanted, and would silently drop out of every store.
    """
    tenant = attrs.get("lacrel.tenant")
    if tenant is None or tenant == "":
        return None
    if not isinstance(tenant, str) or not tenant.strip():
        raise EvidenceError(f"lacrel.tenant must be a non-empty string, got {tenant!r}")
    return tenant


def _time(column: str, value) -> datetime:
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise EvidenceError(f"{column} {value!r} is not an RFC 3339 time") from None
    if when.tzinfo is None:
        raise EvidenceError(f"{column} {value!r} has no UTC offset")
    return when.astimezone(UTC)


def _recorded_at(value) -> str:
    return _time("started_at", value).strftime("%Y-%m-%dT%H:%M:%SZ")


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
    kept = {k: v for k, v in attrs.items() if k in KEEP_ATTRS}
    for k in SCRUB_ATTRS:
        if k in kept:
            kept[k] = scrubber.walk(kept[k])
    raw = {c: row.get(c) for c in KEEP_COLUMNS} | {"attributes": kept}
    for c in SCRUB_COLUMNS:
        if isinstance(raw[c], str):
            raw[c] = scrubber.text(raw[c])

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
        "target": raw["gen_ai_request_model"] or kept.get("lacrel.target") or "",
        "input_digest": "",
        "output_digest": "",
        "verdict": verdict,
        "policy_ref": policy_ref,
        "raw_ref": f"raw/agentgateway/{eid}.json",
    })
    return event, raw


def read_db(path: Path, scrubber: Scrubber, tenant: str | None, allow_payload_rows: bool = False,
            since: datetime | None = None) -> tuple[list[tuple[Event, dict]], int, datetime | None]:
    """Events for one partition (tenant None = untenanted), ordered by row id,
    how many of the kept rows had a body captured (has_payload = 1), and the
    newest completed_at in the log (the next cursor; None for an empty log).

    With `since` (the store's cursor), rows that completed more than LOOKBACK
    before it are skipped unparsed: an earlier collect already read them.

    Opens the database read-only and never reads request_log_payloads.
    Nothing is written here.
    """
    path = Path(path)
    # as_uri() percent-encodes '?', '#' and spaces, so the path is never read as URI options.
    uri = path.resolve().as_uri() + "?mode=ro"
    pairs: list[tuple[Event, dict]] = []
    payload_rows = 0
    newest: datetime | None = None
    cutoff = since - LOOKBACK if since else None
    try:
        conn = sqlite3.connect(uri, uri=True)
        try:
            have = {r[1] for r in conn.execute("PRAGMA table_info(request_logs)")}
            if not have:
                raise EvidenceError(f"{path} has no request_logs table")
            missing = [c for c in (*KEEP_COLUMNS, "attributes_json") if c not in have]
            if missing:
                raise EvidenceError(f"{path}: request_logs has no column {', '.join(missing)}")
            cols = ", ".join(f'"{c}"' for c in (*KEEP_COLUMNS, "attributes_json"))
            # Rows are streamed, not fetched all at once: the log holds every
            # tenant's history and only grows.
            for values in conn.execute(f"SELECT {cols} FROM request_logs ORDER BY id"):  # noqa: S608
                row = dict(zip((*KEEP_COLUMNS, "attributes_json"), values, strict=True))
                try:
                    completed = _time("completed_at", row["completed_at"])
                    newest = max(newest, completed) if newest else completed
                    if cutoff and completed < cutoff:
                        continue
                    attrs = parse_attributes(row["attributes_json"])
                    row_tenant = tenant_of(attrs)
                except EvidenceError as exc:
                    raise EvidenceError(f"row {row['id']}: {exc}") from exc
                if row_tenant != tenant:
                    continue
                if row["has_payload"]:
                    if not allow_payload_rows:
                        raise EvidenceError(
                            f"row {row['id']}: has_payload = 1 (the gateway is storing request bodies); "
                            "rerun with --allow-payload-rows if that is intended")
                    payload_rows += 1
                pairs.append(normalize(row, attrs, scrubber))
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise EvidenceError(f"cannot read {path}: {exc}") from exc
    return pairs, payload_rows, newest
