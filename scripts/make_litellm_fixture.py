"""Regenerate tests/fixtures/litellm/standard_logging.jsonl.

Dev only. Needs `pip install litellm==1.110.2` in a separate venv; litellm is
not a dependency of lacrel. Every value is fictional demo data.

LiteLLM runs mock calls offline and hands each StandardLoggingPayload to a
CustomLogger. The script then pins what would vary between runs (ids, times,
response ids) and removes tracebacks (they hold host paths). Two fields the
SDK cannot produce without a proxy (key metadata, guardrail entries) are set
by hand in the shape LiteLLM's proxy writes, and are marked below.
"""
import asyncio
import json
import sys
from pathlib import Path

import httpx
import litellm
from litellm.integrations.custom_logger import CustomLogger

OUT = Path(__file__).resolve().parent.parent / "tests/fixtures/litellm/standard_logging.jsonl"
MODEL = "gpt-4o-mini"
BASE_EPOCH = 1794233700  # 2026-11-09T14:15:00Z

CALLS = [
    # (run, minutes after base, prompt, mock outcome)
    ("r1-20261109", 0, "Triage checklist for fictional patient FT-0447 (demo data).",
     "Fictional checklist: verify coverage; summarize discharge instructions."),
    ("r1-20261109", 7, "Summarize fictional note V-8812. Contact on file: ft0447@example.com, SSN 123-45-6789 (fictional).",
     "Fictional summary: routine follow-up, two medication changes."),
    ("r2-20261111", 2886, "Coverage check for fictional policy POL-3311 (demo data).",
     "Fictional result: policy active; imaging needs pre-approval."),
    ("r2-20261111", 2888, "Look up the full fictional record for FT-0447.", "guardrail"),
    ("r2-20261111", 2889, "Call the fictional south-tenant model.", 403),
    ("r3-20261112", 4275, "Summarize fictional discharge instructions DX-55.", 429),
    ("r3-20261112", 4278, "Queue weekly fictional utilization digest U-12.", 500),
]

captured = []


class Capture(CustomLogger):
    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        captured.append(kwargs["standard_logging_object"])

    async def async_log_failure_event(self, kwargs, response_obj, start_time, end_time):
        captured.append(kwargs["standard_logging_object"])


def mock_for(outcome):
    req = httpx.Request("POST", "http://fictional.invalid/v1/chat/completions")
    if outcome == 403:
        return litellm.PermissionDeniedError(
            message="fictional: key not allowed for model", llm_provider="openai",
            model=MODEL, response=httpx.Response(403, request=req))
    if outcome == 429:
        # The proxy's own per-key limit, not the vendor's.
        return litellm.RateLimitError(
            message="fictional: rpm limit reached", llm_provider="openai", model=MODEL,
            category="litellm_rate_limit")
    if outcome == 500:
        return Exception("fictional upstream error")
    if outcome == "guardrail":
        # A guardrail block raises; the proxy answers 400 and logs a failure.
        return litellm.BadRequestError(
            message="fictional-phi-guard: request blocked", llm_provider="openai", model=MODEL)
    return outcome


async def run():
    litellm.callbacks = [Capture()]
    for run_id, _, prompt, outcome in CALLS:
        try:
            await litellm.acompletion(
                model=MODEL, messages=[{"role": "user", "content": prompt}],
                mock_response=mock_for(outcome), litellm_trace_id=run_id,
                metadata={"user_api_key_alias": "north-claims-key"})
        except Exception:
            pass
    await asyncio.sleep(3)  # callbacks run on LiteLLM's logging worker


def pin(i, payload):
    run_id, minutes, _, outcome = CALLS[i]
    n = i + 1
    call_id = f"5e1f0000-0000-4000-8000-{n:012d}"
    start = BASE_EPOCH + minutes * 60
    payload["id"] = f"chatcmpl-fictional-{n:04d}" if payload["status"] == "success" else call_id
    payload["litellm_call_id"] = call_id
    payload["startTime"] = start + 0.25
    payload["endTime"] = start + 1.5
    payload["completionStartTime"] = start + 1.5
    payload["response_time"] = 1.25
    if isinstance(payload.get("response"), dict) and payload["response"]:
        payload["response"]["id"] = payload["id"]
        payload["response"]["created"] = start + 1
    payload.pop("model_map_information", None)  # ~8 KB price table, not evidence
    if payload.get("error_information"):
        payload["error_information"]["traceback"] = ""
    md = payload["metadata"]
    # Proxy-only fields, set by hand: the SDK has no virtual keys or teams.
    md["user_api_key_alias"] = "north-claims-key"
    md["user_api_key_team_alias"] = "north"
    md["user_api_key_user_email"] = "ops-lead@example.com"
    payload["requester_ip_address"] = "192.0.2.10"
    # Proxy-only, set by hand. Statuses follow litellm's _get_status_fields:
    # a block raises (request fails, entry "guardrail_intervened"); a mask
    # lets the call through (entry "success", response "mask").
    if outcome == 403:
        # The proxy's own key check raises ProxyException, which has no
        # llm_provider; the SDK can only raise provider-shaped errors.
        payload["error_information"]["error_class"] = "ProxyException"
        payload["error_information"]["llm_provider"] = ""
    if outcome == "guardrail":
        payload["status_fields"]["guardrail_status"] = "guardrail_intervened"
        payload["guardrail_information"] = [{
            "guardrail_name": "fictional-phi-guard", "guardrail_mode": "pre_call",
            # Bedrock-style entries echo the prompt; the collector must drop it.
            "guardrail_request": {"text": "Fictional member Rosa Vance, DOB 1961-04-02"},
            "guardrail_response": "fictional-phi-guard: request blocked",
            "guardrail_status": "guardrail_intervened",
            "match_details": [{"type": "NAME", "text": "Rosa Vance"}]}]
    elif n == 2:
        payload["status_fields"]["guardrail_status"] = "success"
        payload["guardrail_information"] = [{
            "guardrail_name": "fictional-pii-mask", "guardrail_mode": "pre_call",
            "guardrail_response": "mask", "guardrail_status": "success",
            "masked_entity_count": {"EMAIL_ADDRESS": 1, "US_SSN": 1}}]
    return payload


def main():
    asyncio.run(run())
    if len(captured) != len(CALLS):
        sys.exit(f"captured {len(captured)} payloads, expected {len(CALLS)}")
    captured.sort(key=lambda p: p["startTime"])  # logging worker order can vary
    lines = [json.dumps(pin(i, p), sort_keys=True, default=str) for i, p in enumerate(captured)]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} payloads to {OUT}")


if __name__ == "__main__":
    main()
