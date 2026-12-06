"""The v0 event record (SPEC: Event record)."""
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import EvidenceError

# Empty when the source did not capture the body (SPEC: empty digest rule).
DIGEST = r"^([0-9a-f]{64})?$"


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    event_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    recorded_at: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    source: Literal["litellm", "agt", "agentgateway"]
    run_id: str = Field(min_length=1)
    actor: str
    action: Literal["model call", "tool call", "policy verdict"]
    target: str
    input_digest: str = Field(pattern=DIGEST)
    output_digest: str = Field(pattern=DIGEST)
    verdict: Literal["allow", "deny", "escalate", "n/a"]
    policy_ref: str
    raw_ref: str = Field(pattern=r"^raw/[a-z]+/[A-Za-z0-9._-]+\.json$")

    @classmethod
    def model_validate(cls, obj, **kw):
        try:
            return super().model_validate(obj, **kw)
        except ValidationError as exc:
            raise EvidenceError(f"invalid event: {exc.errors()[0]['loc']}: {exc.errors()[0]['msg']}") from exc

    @classmethod
    def from_line(cls, raw: bytes) -> "Event":
        try:
            obj = json.loads(raw)
        except ValueError as exc:
            raise EvidenceError(f"event line is not JSON: {exc}") from exc
        return cls.model_validate(obj)

    def sort_key(self):
        return (self.recorded_at, self.event_id)
