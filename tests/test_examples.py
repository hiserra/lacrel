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


def test_starter_mappings_load_and_map_every_event(tmp_path):
    from lacrel import index, mapping
    from lacrel.collectors import agentgateway as agw
    from lacrel.scrub import Scrubber
    from gateway_db import make_db

    maps = mapping.load(Path(__file__).parents[1] / "examples" / "mappings")
    assert len(maps) == 4 and {m.status for m in maps} == {"illustrative"}
    pairs, _, _ = agw.read_db(make_db(tmp_path / "log.db"), Scrubber.default(), "north")
    events = sorted((e for e, _ in pairs), key=lambda e: e.sort_key())
    idx = index.build(events, maps, name="x", data_class="d", partition={"tenant": "north"})
    assert idx["unmapped_event_ids"] == []
