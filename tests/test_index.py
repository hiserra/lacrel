"""The control index: index.json content and index.md text."""
from pathlib import Path

import pytest

from lacrel import canonical, index, mapping
from lacrel.collectors import agentgateway as agw
from lacrel.scrub import Scrubber
from gateway_db import make_db
from test_mapping import make_event

FIXTURES = Path(__file__).parent / "fixtures" / "mappings"
ARGS = dict(name="longhorn-m1", data_class="fictional-demo", partition={"source": "agentgateway", "tenant": "north"})
ALLOW = "29366602-c427-5c25-a6d3-650cb3b1671f"
DENY_MODEL = "e3aab959-aad3-5bf4-b34b-a7f178b680e2"
DENY_RATE = "f3386dff-5f97-5276-8dc1-d4a45f991ff6"


@pytest.fixture
def north(tmp_path):
    pairs, _, _ = agw.read_db(make_db(tmp_path / "log.db"), Scrubber.default(), "north")
    return sorted((e for e, _ in pairs), key=lambda e: e.sort_key())


def controls(idx):
    return {c["control"]: c["event_ids"] for c in idx["controls"]}


def test_index_counts_and_unmapped(north, tmp_path):
    idx = index.build(north, mapping.load(FIXTURES), **ARGS)
    assert [c["control"] for c in idx["controls"]] == ["DP-1", "DP-2", "DS-1", "DS-2"]
    assert controls(idx) == {
        "DS-1": sorted([ALLOW, DENY_MODEL, DENY_RATE]),
        "DS-2": [DENY_MODEL, DENY_RATE],
        "DP-1": [DENY_MODEL],
        "DP-2": [],
    }
    assert idx["unmapped_event_ids"] == []
    assert idx["event_count"] == 3
    assert idx["partition"] == "tenant north"

    only = tmp_path / "only"
    only.mkdir()
    (only / "demo-privacy.toml").write_bytes((FIXTURES / "demo-privacy.toml").read_bytes())
    idx = index.build(north, mapping.load(only), **ARGS)
    assert idx["unmapped_event_ids"] == [ALLOW, DENY_RATE]


def test_index_is_canonical_json(north):
    maps = mapping.load(FIXTURES)
    first = canonical.event_line(index.build(north, maps, **ARGS))
    assert first == canonical.event_line(index.build(north, maps, **ARGS))


def test_mapping_text_is_escaped():
    assert index.md("~~x~~ &amp; [a](b) | #1\x1b") == "\\~\\~x\\~\\~ \\&amp; \\[a\\](b) \\| \\#1\ufffd"


def test_markdown_none_sections():
    e = make_event()
    text = index.render_md(index.build([e], mapping.load(FIXTURES), **ARGS)).decode("utf-8")
    assert "## Refused and escalated calls\n\nNone." in text
    assert "## Events with no mapped control\n\nNone." in text
    assert text.endswith("\n") and not text.endswith("\n\n")
    assert "Events: 1 across 1 run, " in text


def test_event_text_is_shown_as_code():
    e = make_event(run_id="r|1\n[x](http://e.invalid)", target="~~struck~~",
                   policy_ref="&lt;b&gt; www.e.invalid `tick`", verdict="deny")
    text = index.render_md(index.build([e], mapping.load(FIXTURES), **ARGS)).decode("utf-8")
    runs = text.split("## Runs\n\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert len(runs) == 3
    assert runs[2].startswith("| `r\\|1 [x](http://e.invalid)` |")
    refused = text.split("## Refused and escalated calls\n\n", 1)[1].split("\n\n", 1)[0].splitlines()
    assert refused == ["- 2026-11-25T22:43:14Z deny `~~struck~~`: "
                       "`` &lt;b&gt; www.e.invalid `tick` `` (run `r|1 [x](http://e.invalid)`)"]


def test_control_characters_are_replaced():
    e = make_event(target="a\x1b[8mb", policy_ref="p\x00q\u202eR\x7f\u061c", verdict="deny")
    text = index.render_md(index.build([e], mapping.load(FIXTURES), **ARGS)).decode("utf-8")
    for ch in ("\x1b", "\x00", "\u202e", "\x7f", "\u061c"):
        assert ch not in text
    assert "`a\ufffd[8mb`" in text and "`p\ufffdq\ufffdR\ufffd\ufffd`" in text


def test_index_states_digest_coverage(north):
    idx = index.build(north, mapping.load(FIXTURES), **ARGS)
    assert (idx["input_digest_count"], idx["output_digest_count"]) == (0, 0)
    text = index.render_md(idx).decode("utf-8")
    assert "Digest coverage: input digests: 0 of 3 events; output digests: 0 of 3\n" in text
    assert "the event IDs are in index.json" in text
