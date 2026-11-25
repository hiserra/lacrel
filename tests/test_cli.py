from pathlib import Path

from click.testing import CliRunner

from lacrel.cli import cli

FIXTURE = Path(__file__).parent / "fixtures" / "litellm" / "standard_logging.jsonl"


def run(*args, env=None):
    return CliRunner().invoke(cli, [str(a) for a in args], env=env)


def test_collect_then_package(tmp_path):
    r = run("collect", "--source", "litellm", FIXTURE, "--store", tmp_path / "s")
    assert r.exit_code == 0, r.output
    assert "7 new events" in r.output
    (tmp_path / "out").mkdir()
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path / "out",
            "--data-class", "fictional-demo", "--date", "20261123")
    assert r.exit_code == 0, r.output
    [pkg] = (tmp_path / "out").iterdir()
    assert r.output.strip().endswith(str(pkg))


def test_date_from_source_date_epoch(tmp_path):
    run("collect", "--source", "litellm", FIXTURE, "--store", tmp_path / "s")
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path,
            "--data-class", "fictional-demo", env={"SOURCE_DATE_EPOCH": "1795392000"})
    assert r.exit_code == 0, r.output
    assert "demo-20261123-" in r.output


def test_data_error_exits_1_with_one_line(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{nope\n")
    r = run("collect", "--source", "litellm", bad, "--store", tmp_path / "s")
    assert r.exit_code == 1
    assert r.output.startswith("error: ") and r.output.count("\n") == 1


def test_usage_error_exits_2(tmp_path):
    r = run("collect", "--source", "nope", FIXTURE, "--store", tmp_path / "s")
    assert r.exit_code == 2


def test_sign_requires_signer_identity(tmp_path):
    run("collect", "--source", "litellm", FIXTURE, "--store", tmp_path / "s")
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path,
            "--data-class", "fictional-demo", "--date", "20261123", "--sign")
    assert r.exit_code == 2
    assert "--signer-identity" in r.output


def test_failed_signing_removes_the_package(tmp_path, monkeypatch):
    from lacrel import sign
    from lacrel.errors import EvidenceError

    def boom(*a):
        raise EvidenceError("signing failed: fictional")
    monkeypatch.setattr(sign, "sign_manifest", boom)
    run("collect", "--source", "litellm", FIXTURE, "--store", tmp_path / "s")
    (tmp_path / "out").mkdir()
    r = run("package", tmp_path / "s", "--name", "demo", "--out", tmp_path / "out",
            "--data-class", "fictional-demo", "--date", "20261123", "--sign",
            "--signer-identity", "ci@example.invalid", "--signer-issuer", "https://issuer.invalid")
    assert r.exit_code == 1
    assert "signing failed" in r.output
    assert list((tmp_path / "out").iterdir()) == []
