import json
import sqlite3
from pathlib import Path

import pytest
from click.testing import CliRunner

from lacrel.cli import cli
from gateway_db import FIXTURE_ROWS, make_db


def run(*args, env=None):
    return CliRunner().invoke(cli, [str(a) for a in args], env=env)


@pytest.fixture
def db(tmp_path):
    return make_db(tmp_path / "log.db")


def collect(db, store, *partition):
    return run("collect", "--source", "agentgateway", "--db", db, "--store", store, *partition)


def test_collect_then_package(tmp_path, db):
    r = collect(db, tmp_path / "s", "--tenant", "north")
    assert r.exit_code == 0, r.output
    assert "3 new events" in r.output
    (tmp_path / "out").mkdir()
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path / "out",
            "--data-class", "fictional-demo", "--date", "20261123")
    assert r.exit_code == 0, r.output
    [pkg] = (tmp_path / "out").iterdir()
    assert r.output.strip().endswith(str(pkg))


def test_date_from_source_date_epoch(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path,
            "--data-class", "fictional-demo", env={"SOURCE_DATE_EPOCH": "1795392000"})
    assert r.exit_code == 0, r.output
    assert "demo-20261123-" in r.output


def test_data_error_exits_1_with_one_line(tmp_path):
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    r = collect(empty, tmp_path / "s", "--tenant", "north")
    assert r.exit_code == 1
    assert r.output.startswith("error: ") and r.output.count("\n") == 1


@pytest.mark.parametrize("args", [
    ["--source", "litellm", "--tenant", "north"],
    ["--source", "agentgateway"],
    ["--source", "agentgateway", "--tenant", "north", "--untenanted"],
    ["--source", "agentgateway", "--tenant", ""],
    ["--source", "agentgateway", "--tenant", "north", "--digest-only"],
])
def test_usage_errors_exit_2(tmp_path, db, args):
    r = run("collect", "--db", db, "--store", tmp_path / "s", *args)
    assert r.exit_code == 2, r.output
    assert not (tmp_path / "s").exists()


def test_positional_log_is_a_usage_error(tmp_path, db):
    r = run("collect", db, "--source", "agentgateway", "--store", tmp_path / "s", "--tenant", "north")
    assert r.exit_code == 2


def test_sign_requires_signer_identity(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path,
            "--data-class", "fictional-demo", "--date", "20261123", "--sign")
    assert r.exit_code == 2
    assert "--signer-identity" in r.output


def test_failed_signing_removes_the_package(tmp_path, monkeypatch, db):
    from lacrel import sign
    from lacrel.errors import EvidenceError

    def boom(*a):
        raise EvidenceError("signing failed: fictional")
    monkeypatch.setattr(sign, "sign_manifest", boom)
    collect(db, tmp_path / "s", "--tenant", "north")
    (tmp_path / "out").mkdir()
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path / "out",
            "--data-class", "fictional-demo", "--date", "20261123", "--sign",
            "--signer-identity", "ci@example.invalid", "--signer-issuer", "https://issuer.invalid")
    assert r.exit_code == 1
    assert "signing failed" in r.output
    assert list((tmp_path / "out").iterdir()) == []


def test_payload_rows_need_flag(tmp_path):
    rows = list(FIXTURE_ROWS)
    rows[1] = rows[1] | {"has_payload": 1}
    db = make_db(tmp_path / "log.db", rows)
    r = collect(db, tmp_path / "s", "--tenant", "north")
    assert r.exit_code == 1
    assert "has_payload" in r.output
    assert not (tmp_path / "s" / "events.jsonl").exists()
    r = CliRunner().invoke(cli, ["collect", "--source", "agentgateway", "--db", str(db), "--store",
                                 str(tmp_path / "s"), "--tenant", "north", "--allow-payload-rows"])
    assert r.exit_code == 0, r.output
    warnings = r.stderr.splitlines()
    assert len(warnings) == 1 and warnings[0].startswith("warning: 1 rows")
    assert "3 new events" in r.stdout


def test_store_reused_with_other_tenant_exits_1_and_is_intact(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    before = {p: p.read_bytes() for p in (tmp_path / "s").rglob("*") if p.is_file()}
    r = collect(db, tmp_path / "s", "--tenant", "south")
    assert r.exit_code == 1
    assert "partition" in r.output
    assert {p: p.read_bytes() for p in (tmp_path / "s").rglob("*") if p.is_file()} == before


def test_every_row_lands_in_exactly_one_store(tmp_path, db):
    parts = {"north": ["--tenant", "north"], "south": ["--tenant", "south"], None: ["--untenanted"]}
    seen = {}
    for tenant, args in parts.items():
        store = tmp_path / str(tenant)
        assert collect(db, store, *args).exit_code == 0
        events = [json.loads(line) for line in (store / "events.jsonl").read_bytes().splitlines()]
        seen[tenant] = {e["event_id"] for e in events}
        for e in events:
            raw = json.loads((store / e["raw_ref"]).read_bytes())
            assert raw["attributes"].get("lacrel.tenant") == tenant
    assert [len(seen[t]) for t in parts] == [3, 2, 1]
    assert len(set().union(*seen.values())) == len(FIXTURE_ROWS)


def test_store_path_that_is_a_file_is_a_one_line_error(tmp_path, db):
    (tmp_path / "afile").write_text("x")
    r = collect(db, tmp_path / "afile", "--tenant", "north")
    assert r.exit_code == 1
    assert r.output.startswith("error: ") and r.output.count("\n") == 1


def test_corrupt_partition_file_is_a_one_line_error(tmp_path, db):
    (tmp_path / "s").mkdir()
    (tmp_path / "s" / "partition.json").write_text("{not json")
    for r in (collect(db, tmp_path / "s", "--tenant", "north"),
              run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path / "out",
                  "--data-class", "fictional-demo", "--date", "20261123")):
        assert r.exit_code == 1
        assert r.output == f"error: {tmp_path / 's' / 'partition.json'} is not valid JSON\n"


def north_row(row_id, completed_at):
    return FIXTURE_ROWS[1] | {"id": row_id, "started_at": completed_at, "completed_at": completed_at}


def insert(db, *rows):
    conn = sqlite3.connect(db)
    for row in rows:
        conn.execute(f"INSERT INTO request_logs ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",  # noqa: S608
                     list(row.values()))
    conn.commit()
    conn.close()


def test_recollect_skips_rows_older_than_the_lookback(tmp_path):
    # The log only grows: a re-collect must not parse its whole history again.
    db = make_db(tmp_path / "log.db", [*FIXTURE_ROWS, north_row("later-1", "2026-11-26T03:00:00+00:00")])
    assert "4 new events" in collect(db, tmp_path / "s", "--tenant", "north").output
    conn = sqlite3.connect(db)
    # Every row from 2026-11-25 is now unreadable; a full rescan would fail on it.
    conn.execute("UPDATE request_logs SET attributes_json = 'not json' WHERE completed_at < '2026-11-26'")
    conn.commit()
    conn.close()
    insert(db, north_row("later-2", "2026-11-26T03:05:00+00:00"))
    r = collect(db, tmp_path / "s", "--tenant", "north")
    assert r.exit_code == 0, r.output
    assert "1 new events" in r.output


def test_row_written_late_within_the_lookback_is_collected(tmp_path):
    # Rows land when a call completes, so a long call can arrive after later ones.
    db = make_db(tmp_path / "log.db")
    assert collect(db, tmp_path / "s", "--tenant", "north").exit_code == 0
    insert(db, north_row("late-1", "2026-11-25T22:00:00+00:00"))
    r = collect(db, tmp_path / "s", "--tenant", "north")
    assert r.exit_code == 0, r.output
    assert "1 new events" in r.output


def test_cursor_stays_out_of_the_package(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    assert (tmp_path / "s" / "cursor.json").exists()
    (tmp_path / "out").mkdir()
    run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path / "out",
        "--data-class", "fictional-demo", "--date", "20261123")
    [pkg] = (tmp_path / "out").iterdir()
    assert not list(pkg.rglob("cursor.json"))


MAPPINGS = Path(__file__).parent / "fixtures" / "mappings"
MAPPED = next((Path(__file__).parent / "golden" / "mapped").iterdir())


def map_args(store, *extra):
    return ("map", store, "--mappings", MAPPINGS, "--name", "longhorn-m1",
            "--data-class", "fictional-demo", *extra)


def test_map_prints_the_index_package_would_seal(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    r = CliRunner().invoke(cli, [str(a) for a in map_args(tmp_path / "s")])
    assert r.exit_code == 0, r.output
    assert r.stdout_bytes == (MAPPED / "index.md").read_bytes()
    r = CliRunner().invoke(cli, [str(a) for a in map_args(tmp_path / "s", "--json")])
    assert r.exit_code == 0, r.output
    assert r.stdout_bytes == (MAPPED / "index.json").read_bytes()


def test_map_bad_mapping_exits_1(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    maps = tmp_path / "maps"
    maps.mkdir()
    (maps / "bad.toml").write_text('framework = "F"\n')
    r = run("map", tmp_path / "s", "--mappings", maps, "--name", "x", "--data-class", "d")
    assert r.exit_code == 1
    assert r.output.startswith("error: bad.toml") and r.output.count("\n") == 1


def test_map_store_without_partition_exits_1(tmp_path):
    (tmp_path / "s").mkdir()
    r = run(*map_args(tmp_path / "s"))
    assert r.exit_code == 1 and "partition" in r.output


def test_error_text_cannot_drive_the_terminal(tmp_path, db):
    collect(db, tmp_path / "s", "--tenant", "north")
    maps = tmp_path / "maps"
    maps.mkdir()
    (maps / "bad\x1b[31m.toml").write_text('framework = "F"\n')
    r = run("map", tmp_path / "s", "--mappings", maps, "--name", "x", "--data-class", "d")
    assert r.exit_code == 1
    assert "\x1b" not in r.output and "bad�[31m.toml" in r.output
