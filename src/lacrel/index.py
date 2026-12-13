"""index.json and index.md: which controls each event is evidence for."""
import re

from .mapping import Mapping
from .readme import partition_text
from .schema import Event

NOTE = ("Control mappings marked illustrative are starter skeletons whose wording "
        "has not been checked against the primary source. Not legal advice.")
MD_SPECIAL = "\\`*_[]<>|#~&"
# Control and bidi-override characters could hide or reorder text in a
# terminal (lacrel map) or a Markdown viewer; they are shown as U+FFFD.
HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def build(events: list[Event], mappings: list[Mapping], *, name: str, data_class: str,
          partition: dict) -> dict:
    """The index for `events` (sorted by Event.sort_key) under `mappings`."""
    found: dict[tuple[str, str], dict] = {}
    mapped: set[str] = set()
    for m in mappings:
        for rule in m.rules:
            hits = [e.event_id for e in events if rule.matches(e)]
            mapped.update(hits)
            for c in rule.controls:
                entry = found.setdefault((m.file, c.id), {
                    "control": c.id, "event_ids": set(), "file": m.file,
                    "framework": m.framework, "rules": set(), "status": m.status, "title": c.title})
                entry["event_ids"].update(hits)
                entry["rules"].add(rule.id)
    controls = [dict(v, event_ids=sorted(v["event_ids"]), rules=sorted(v["rules"]))
                for _, v in sorted(found.items())]

    runs: dict[str, list[Event]] = {}
    for e in events:
        runs.setdefault(e.run_id, []).append(e)
    run_list = []
    for run_id, run in runs.items():
        verdicts: dict[str, int] = {}
        for e in run:
            verdicts[e.verdict] = verdicts.get(e.verdict, 0) + 1
        run_list.append({"event_count": len(run), "first": run[0].recorded_at,
                         "last": run[-1].recorded_at, "run_id": run_id,
                         "verdicts": dict(sorted(verdicts.items()))})
    run_list.sort(key=lambda r: (r["first"], r["run_id"]))

    return {
        "controls": controls,
        "data_class": data_class,
        "event_count": len(events),
        "input_digest_count": sum(1 for e in events if e.input_digest),
        "note": NOTE,
        "output_digest_count": sum(1 for e in events if e.output_digest),
        "package": name,
        "partition": partition_text(partition),
        "refused": [{"event_id": e.event_id, "policy_ref": e.policy_ref,
                     "recorded_at": e.recorded_at, "run_id": e.run_id,
                     "target": e.target, "verdict": e.verdict}
                    for e in events if e.verdict in ("deny", "escalate")],
        "runs": run_list,
        "unmapped_event_ids": sorted(e.event_id for e in events if e.event_id not in mapped),
    }


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _clean(text: str) -> str:
    return HIDDEN.sub("\ufffd", re.sub(r"[\r\n\t]", " ", text))


def md(text: str) -> str:
    """Mapping-file text (operator-written), shown as plain text in Markdown."""
    return "".join("\\" + ch if ch in MD_SPECIAL else ch for ch in _clean(text))


def code(text: str, table: bool = False) -> str:
    """Event text (from gateway logs, so untrusted) as a Markdown code span.

    Nothing inside a code span renders as markup, HTML, an entity or a link.
    In a table cell, `|` still ends the cell unless escaped.
    """
    text = _clean(text)
    if not text:
        return "(none)"
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if "`" in (text[0], text[-1]) or (text[0] == " " and text[-1] == " ") else ""
    if table:
        text = text.replace("|", "\\|")
    return f"{fence}{pad}{text}{pad}{fence}"


def render_md(index: dict) -> bytes:
    runs = index["runs"]
    span = (f"{min(r['first'] for r in runs)} to {max(r['last'] for r in runs)}"
            if runs else "-")
    lines = [
        f"# Control index - {md(index['package'])}",
        "",
        f"Data class: {md(index['data_class'])}",
        f"Partition: {md(index['partition'])}",
        f"Events: {index['event_count']} across {_count(len(runs), 'run')}, {span}",
        f"Digest coverage: input digests: {index['input_digest_count']} of {index['event_count']} "
        f"events; output digests: {index['output_digest_count']} of {index['event_count']}",
        "",
        "This index counts, for each control, the recorded events that are evidence",
        "for it; the event IDs are in index.json. It is built from the mapping files",
        f"in mappings/. {index['note']}",
        "",
        "## Controls",
        "",
        "| Framework | Control | Status | Events |",
        "| --- | --- | --- | --- |",
    ]
    for c in index["controls"]:
        lines.append(f"| {md(c['framework'])} | {md(c['control'])} {md(c['title'])} "
                     f"| {c['status']} | {len(c['event_ids'])} |")
    lines += ["", "## Runs", "",
              "| Run | First event | Last event | Events | Verdicts |",
              "| --- | --- | --- | --- | --- |"]
    for r in runs:
        verdicts = ", ".join(f"{n} {v}" for v, n in r["verdicts"].items())
        lines.append(f"| {code(r['run_id'], table=True)} | {r['first']} | {r['last']} | {r['event_count']} "
                     f"| {verdicts} |")
    lines += ["", "## Refused and escalated calls", ""]
    for e in index["refused"]:
        target = code(e["target"]) if e["target"] else "(no model)"
        lines.append(f"- {e['recorded_at']} {e['verdict']} {target}: {code(e['policy_ref'])} "
                     f"(run {code(e['run_id'])})")
    if not index["refused"]:
        lines.append("None.")
    unmapped = len(index["unmapped_event_ids"])
    lines += ["", "## Events with no mapped control", "",
              f"{_count(unmapped, 'event')}; their IDs are in index.json (unmapped_event_ids)."
              if unmapped else "None."]
    return ("\n".join(lines) + "\n").encode("utf-8")
