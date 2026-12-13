"""mappings/*.toml: load, validate, match rules to events."""
from pathlib import Path

import pytest

from lacrel.errors import EvidenceError
from lacrel.mapping import load
from lacrel.schema import Event

FIXTURES = Path(__file__).parent / "fixtures" / "mappings"
GOOD = """\
framework = "F"
status = "illustrative"

[[rules]]
id = "r1"
when = { action = "model call" }
controls = [{ id = "C-1", title = "T" }]
"""


def make_event(**overrides) -> Event:
    fields = dict(
        event_id="29366602-c427-5c25-a6d3-650cb3b1671f",
        recorded_at="2026-11-25T22:43:14Z",
        source="agentgateway",
        run_id="run-1",
        actor="north",
        action="model call",
        target="north-model",
        input_digest="",
        output_digest="",
        verdict="allow",
        policy_ref="agentgateway-key:north",
        raw_ref="raw/agentgateway/29366602-c427-5c25-a6d3-650cb3b1671f.json",
    )
    fields.update(overrides)
    return Event.model_validate(fields)


def write(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


def rule(mappings, file, rule_id):
    [m] = [m for m in mappings if m.file == file]
    [r] = [r for r in m.rules if r.id == rule_id]
    return r


def test_load_fixture_mappings():
    mappings = load(FIXTURES)
    assert [m.file for m in mappings] == ["demo-privacy.toml", "demo-security.toml"]
    security = mappings[1]
    assert security.status == "illustrative"
    assert len(security.rules) == 2
    assert rule(mappings, "demo-security.toml", "every-call-logged").when.action == ["model call"]


def test_rule_matching(tmp_path):
    blocked = rule(load(FIXTURES), "demo-privacy.toml", "south-model-blocked")
    assert blocked.matches(make_event(verdict="deny", target="south-model"))
    assert not blocked.matches(make_event(verdict="deny", target="north-model"))
    assert not blocked.matches(make_event(verdict="allow", target="south-model"))

    either = GOOD.replace('when = { action = "model call" }',
                          'when = { action = ["model call", "tool call"] }')
    [m] = load(write(tmp_path, "a.toml", either))
    assert m.rules[0].matches(make_event(action="model call"))
    assert m.rules[0].matches(make_event(action="tool call"))
    assert not m.rules[0].matches(make_event(action="policy verdict"))


def test_unknown_action_value_is_rejected(tmp_path):
    bad = GOOD + '\n[[rules]]\nid = "second-rule"\nwhen = { action = "model-call" }\n' \
        'controls = [{ id = "C-2", title = "T2" }]\n'
    with pytest.raises(EvidenceError) as exc:
        load(write(tmp_path, "typo.toml", bad))
    msg = str(exc.value)
    assert msg.startswith("typo.toml: rule 'second-rule': when.action: unknown action 'model-call'")
    assert "model call" in msg and "Value error" not in msg


def test_unknown_key_is_rejected(tmp_path):
    bad = GOOD.replace('when = { action = "model call" }', 'when = { actor = "x" }')
    with pytest.raises(EvidenceError, match="extra.toml"):
        load(write(tmp_path, "extra.toml", bad))


def test_empty_when_is_rejected(tmp_path):
    bad = GOOD.replace('when = { action = "model call" }', "when = {}")
    with pytest.raises(EvidenceError, match="empty.toml"):
        load(write(tmp_path, "empty.toml", bad))


def test_duplicate_rule_id_is_rejected(tmp_path):
    with pytest.raises(EvidenceError, match=r"^dup\.toml: rule id 'r1' appears more than once$"):
        load(write(tmp_path, "dup.toml", GOOD + '\n[[rules]]\nid = "r1"\nwhen = { verdict = "deny" }\n'
                   'controls = [{ id = "C-2", title = "T2" }]\n'))


def test_same_control_two_titles_is_rejected(tmp_path):
    second = '\n[[rules]]\nid = "r2"\nwhen = { verdict = "deny" }\ncontrols = [{ id = "C-1", title = "Other" }]\n'
    with pytest.raises(EvidenceError, match="C-1"):
        load(write(tmp_path, "titles.toml", GOOD + second))


def test_yaml_files_are_rejected(tmp_path):
    write(tmp_path, "a.toml", GOOD)
    write(tmp_path, "old.yaml", "framework: F\n")
    with pytest.raises(EvidenceError) as exc:
        load(tmp_path)
    assert "old.yaml" in str(exc.value) and "TOML" in str(exc.value)


def test_bad_toml_names_the_file(tmp_path):
    (tmp_path / "bad.toml").write_bytes(b"framework =")
    with pytest.raises(EvidenceError, match="bad.toml"):
        load(tmp_path)
    (tmp_path / "bad.toml").write_bytes(b"\xff\xfe")
    with pytest.raises(EvidenceError, match="bad.toml"):
        load(tmp_path)


def test_no_toml_files_is_an_error(tmp_path):
    with pytest.raises(EvidenceError, match=r"no \*\.toml files"):
        load(tmp_path)


def test_one_file_per_framework(tmp_path):
    write(tmp_path, "a.toml", GOOD)
    write(tmp_path, "b.toml", GOOD.replace("C-1", "C-9"))
    with pytest.raises(EvidenceError) as exc:
        load(tmp_path)
    assert "a.toml" in str(exc.value) and "b.toml" in str(exc.value) and "'F'" in str(exc.value)
