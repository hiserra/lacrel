"""The shipped agentgateway logging example (text checks; no YAML dependency)."""
import re
from pathlib import Path

EXAMPLE = Path(__file__).parents[1] / "examples" / "agentgateway" / "lacrel-logging.yaml"
FIELDS = ("lacrel.actor", "lacrel.tenant", "lacrel.target", "lacrel.denial",
          "lacrel.run_id", "lacrel.request_id")


def test_logging_example_sets_each_field_once():
    text = EXAMPLE.read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for field in FIELDS:
        assert len(re.findall(rf"^\s*{re.escape(field)}:", body, re.M)) == 1, field
    assert re.search(r"^\s*llm: metadata\s*$", body, re.M)
    # Only under database.add: adding them under accessLog.add too writes each key twice.
    assert body.count("add:") == 1
    assert body.index("database:") < body.index("add:")


def test_collector_keeps_every_example_field():
    from lacrel.collectors.agentgateway import KEEP_ATTRS
    assert set(FIELDS) <= KEEP_ATTRS
