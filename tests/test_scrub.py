from lacrel.scrub import Scrubber


def test_default_patterns():
    s = Scrubber.default()
    assert s.text("SSN 123-45-6789") == "SSN [REDACTED:ssn]"
    assert s.text("mail a.b@example.org now") == "mail [REDACTED:email] now"
    assert s.text("call (512) 555-0100") == "call [REDACTED:phone]"
    assert s.text("call 512-555-0100") == "call [REDACTED:phone]"


def test_does_not_touch_uuids_or_dates():
    s = Scrubber.default()
    for text in ("5e1f0000-0000-4000-8000-000000000001", "2026-11-09", "POL-3311"):
        assert s.text(text) == text


def test_walks_nested_structures_and_keeps_non_strings():
    s = Scrubber.default()
    obj = {"a": [{"b": "x@y.com"}, 3, None, True], "c": 1.5}
    assert s.walk(obj) == {"a": [{"b": "[REDACTED:email]"}, 3, None, True], "c": 1.5}


def test_extra_patterns_from_file(tmp_path):
    f = tmp_path / "patterns.txt"
    f.write_text("# fictional member ids\nFT-\\d{4}\n\n", encoding="utf-8")
    s = Scrubber.default().with_file(f)
    assert s.text("patient FT-0447") == "patient [REDACTED:custom-1]"
