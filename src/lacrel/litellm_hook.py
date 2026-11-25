"""LiteLLM logging hook: append each StandardLoggingPayload as one JSON line.

This writes the source log that `lacrel collect --source litellm`
reads. It runs inside LiteLLM, so it needs litellm installed there; the rest
of lacrel does not. The log holds prompts and responses as LiteLLM
saw them: protect it like the LiteLLM database. collect scrubs on the way in.

SDK:    litellm.callbacks = [lacrel.litellm_hook.EvidenceLog("run.jsonl")]
Proxy:  set LACREL_LOG, then reference `lacrel.litellm_hook.handler`
        under litellm_settings.callbacks (proxy loading is checked in EVID-10).
"""
import json
import os
import threading
from pathlib import Path

from litellm.integrations.custom_logger import CustomLogger


class EvidenceLog(CustomLogger):
    def __init__(self, path: str | os.PathLike):
        super().__init__()
        self.path = Path(path)
        self._lock = threading.Lock()

    def _write(self, kwargs):
        payload = kwargs.get("standard_logging_object")
        if payload is None:
            return
        line = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False) + "\n"
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._write(kwargs)

    def log_failure_event(self, kwargs, response_obj, start_time, end_time):
        self._write(kwargs)

    async def async_log_success_event(self, kwargs, response_obj, start_time, end_time):
        self._write(kwargs)

    async def async_log_failure_event(self, kwargs, response_obj, start_time, end_time):
        self._write(kwargs)


handler = EvidenceLog(os.environ["LACREL_LOG"]) if os.environ.get("LACREL_LOG") else None
