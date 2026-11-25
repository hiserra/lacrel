"""Exercise history checks through real pushes to an isolated local remote."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2]
ENV = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
ENV.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def run(*args, cwd, ok=True, env=None):
    result = subprocess.run(args, cwd=cwd, env=ENV if env is None else env,
                            capture_output=True, text=True)
    if ok and result.returncode:
        raise AssertionError(f"{args[0]} failed (output withheld)")
    return result


with tempfile.TemporaryDirectory(prefix="hiserra-push-") as tmp:
    root = Path(tmp)
    repo = root / "repo"
    repo.mkdir()
    remote = root / "remote.git"
    run("git", "init", "--bare", "-q", str(remote), cwd=root)
    run("git", "init", "-q", cwd=repo)
    run("git", "config", "user.name", "Hook Test", cwd=repo)
    run("git", "config", "user.email", "test@example.invalid", cwd=repo)
    run("git", "config", "commit.gpgsign", "false", cwd=repo)
    shutil.copytree(SOURCE / ".trunk", repo / ".trunk",
                    ignore=shutil.ignore_patterns("tools", "plugins", "logs", "out", "notifications", "actions", "__pycache__"))
    run("bash", ".trunk/scripts/bootstrap-checks.sh", cwd=repo)
    hook = repo / ".git/hooks/pre-push"
    assert hook.is_file(), "bootstrap did not install the pre-push hook"

    def commit():
        run("git", "add", ".", cwd=repo)
        run("git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture", cwd=repo)

    commit()
    clean = run("git", "rev-parse", "HEAD", cwd=repo).stdout.strip()
    run("git", "push", str(remote), "HEAD:refs/heads/clean", cwd=repo)
    fixture = repo / "fixture.txt"
    fixture.write_text("github_token = gh" + "p_" + "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5" + "\n")
    commit()  # Simulate imported commits bypassing pre-commit.
    fixture.unlink()
    commit()  # The working tree and tip are now clean, but history is not.
    for ref in ("HEAD:refs/heads/imported", "HEAD:refs/heads/clean"):
        result = run("git", "push", str(remote), ref, cwd=repo, ok=False)
        assert result.returncode and "Betterleaks" in result.stderr, "historical secret reached remote"
    run("git", "tag", "-a", "fixture-tag", "-m", "fixture", cwd=repo)
    result = run("git", "push", str(remote), "refs/tags/fixture-tag", cwd=repo, ok=False)
    assert result.returncode and "Betterleaks" in result.stderr, "tag history bypassed scanner"
    for name in ("BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML"):
        policy = '[[rules]]\nid="never"\nregex="NEVER_MATCH_THIS_POLICY"\n'
        result = run("git", "push", str(remote), "HEAD:refs/heads/override", cwd=repo,
                     ok=False, env={**ENV, name: policy})
        assert result.returncode and "Betterleaks" in result.stderr, "override bypassed push scan"
    # Clean historical refs are allowed even if unrelated local refs have findings.
    run("git", "push", str(remote), f"{clean}:refs/heads/another-clean", cwd=repo)
    run("git", "push", str(remote), ":refs/heads/another-clean", cwd=repo)
    fake_bin = root / "bin"
    fake_bin.mkdir()
    fake_trunk = fake_bin / "trunk"
    fake_trunk.write_text("#!/bin/sh\nexit 127\n")
    fake_trunk.chmod(0o755)
    result = run("git", "push", str(remote), f"{clean}:refs/heads/tool-failure", cwd=repo,
                 ok=False, env={**ENV, "PATH": f"{fake_bin}:{ENV['PATH']}"})
    assert result.returncode and "Betterleaks" in result.stderr, "missing scanner did not fail closed"
    assert run("git", "rev-parse", "HEAD", cwd=repo).stdout.strip() != clean
    print("PASS: clean/new refs; imported then removed secrets; existing branch; annotated tags; override rejection; clean unrelated ref; deletion; scanner failure")
