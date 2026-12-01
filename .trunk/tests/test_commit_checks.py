"""Exercise real pre-commit hooks with synthetic fixtures in temporary repos."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2]
BASE_ENV = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
BASE_ENV.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")


def run(*args, cwd, ok=True, env=None):
    result = subprocess.run(args, cwd=cwd, env=BASE_ENV if env is None else env,
                            capture_output=True, text=True)
    if ok and result.returncode:
        raise AssertionError(f"{args[0]} failed (output withheld)")
    return result


with tempfile.TemporaryDirectory(prefix="hiserra-commit-") as tmp:
    root = Path(tmp)
    repo = root / "repo"
    repo.mkdir()
    run("git", "init", "-q", cwd=repo)
    run("git", "config", "user.email", "test@example.invalid", cwd=repo)
    run("git", "config", "user.name", "Hook Test", cwd=repo)
    run("git", "config", "commit.gpgsign", "false", cwd=repo)
    for directory in (".trunk",):
        shutil.copytree(SOURCE / directory, repo / directory,
                        ignore=shutil.ignore_patterns("tools", "plugins", "logs", "out", "notifications", "actions", "__pycache__"))
    old = repo / ".git/hooks/pre-push"
    run("bash", ".trunk/scripts/bootstrap-checks.sh", cwd=repo)
    assert old.read_bytes() == (repo / ".trunk/scripts/pre-push").read_bytes(), "pre-push hook was not installed"
    run("bash", ".trunk/scripts/bootstrap-checks.sh", cwd=repo)

    def commit(passes, reason=None, env=None):
        result = run("git", "commit", "-qm", "fixture", cwd=repo, ok=False, env=env)
        assert (result.returncode == 0) == passes, "unexpected commit result (output withheld)"
        if reason:
            assert reason in result.stderr, "commit blocked for wrong reason"

    run("git", "add", ".", cwd=repo)
    commit(True)  # First commit must work without HEAD.
    before = run("git", "rev-parse", "HEAD", cwd=repo).stdout
    fixture = repo / "fixture.txt"
    fixture.write_text("github_token = gh" + "p_" + "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5" + "\n")
    run("git", "add", "fixture.txt", cwd=repo)
    fixture.write_text("clean on disk\n")
    index_before = run("git", "write-tree", cwd=repo).stdout
    commit(False, "Betterleaks")
    permissive = root / "permissive.toml"
    policy = '[[rules]]\nid = "never"\nregex = "NEVER_MATCH_THIS_POLICY"\n'
    permissive.write_text(policy)
    for name in ("BETTERLEAKS_CONFIG", "GITLEAKS_CONFIG",
                 "BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML"):
        override = policy if name.endswith("_TOML") else str(permissive)
        commit(False, "Betterleaks", {**BASE_ENV, name: override})
    assert run("git", "rev-parse", "HEAD", cwd=repo).stdout == before
    assert run("git", "write-tree", cwd=repo).stdout == index_before
    assert fixture.read_text() == "clean on disk\n"
    run("git", "add", "fixture.txt", cwd=repo)
    commit(True)
    fixture.write_text("github_token = gh" + "p_" + "Ab3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5" + "\n")
    result = run("git", "commit", "-qam", "alternate index fixture", cwd=repo, ok=False)
    assert result.returncode and "Betterleaks" in result.stderr, "git commit -a bypassed staged scanning"
    assert run("git", "show", ":fixture.txt", cwd=repo).stdout == "clean on disk\n", "failed commit -a changed the real index"
    fixture.write_text("clean on disk\n")
    shell = repo / "fixture.sh"
    shell.write_text('#!/bin/sh\necho $unquoted\n')
    run("git", "add", "fixture.sh", cwd=repo)
    shell.write_text('#!/bin/sh\nprintf "%s\\n" clean\n')
    commit(False, "Lint/secret")
    run("git", "add", "fixture.sh", cwd=repo)
    shell.write_text('#!/bin/sh\necho $unquoted\n')
    commit(True)  # Unstaged lint errors must not block staged clean content.
    shell.unlink()
    run("git", "add", "fixture.sh", cwd=repo)
    commit(True)
    fixture.write_text("next clean change\n")
    run("git", "add", "fixture.txt", cwd=repo)
    scanner = run("trunk", "exec", "--", "sh", "-c", "command -v betterleaks", cwd=repo).stdout.strip()
    fake_bin = root / "bin"
    fake_bin.mkdir()
    for name in ("bash", "git", "mktemp", "mkdir", "tar", "cp", "rm", "uname", "awk", "cut",
                 "sha256sum" if shutil.which("sha256sum") else "shasum"):
        (fake_bin / name).symlink_to(shutil.which(name))
    env = {**BASE_ENV, "PATH": str(fake_bin)}
    commit(False, "Trunk is missing", env)
    fake_trunk = fake_bin / "trunk"
    for mode, message in (("exec", "Betterleaks"), ("check", "Lint/secret")):
        # Resolving the pinned scanner works; the named mode fails.
        fake_trunk.write_text('#!/bin/bash\nif [[ $* == *"command -v betterleaks"* ]]; then '
                              f'echo {scanner}; exit 0; fi\nif [[ $1 == {mode} ]]; then exit 127; fi\nexit 0\n')
        fake_trunk.chmod(0o755)
        commit(False, message, env)
    # Keep unrelated hooks untouched, including customized old pre-push hooks.
    old.write_text('#!/bin/sh\nexit 1\n')
    assert run("bash", ".trunk/scripts/bootstrap-checks.sh", cwd=repo, ok=False).returncode
    assert old.read_text() == '#!/bin/sh\nexit 1\n'
    hook = repo / ".git/hooks/pre-commit"
    hook.write_text('#!/bin/sh\nexit 1\n')
    assert run("bash", ".trunk/scripts/bootstrap-checks.sh", cwd=repo, ok=False).returncode
    assert hook.read_text() == '#!/bin/sh\nexit 1\n'
    run("git", "config", "core.hooksPath", "custom-hooks", cwd=repo)
    assert run("bash", ".trunk/scripts/bootstrap-checks.sh", cwd=repo, ok=False).returncode
    assert run("git", "config", "--get", "core.hooksPath", cwd=repo).stdout.strip() == "custom-hooks"
    print("PASS: initial/clean/deletion commits; staged secret/lint blocks; partial staging preserved; missing tools blocked; hook/path preservation")
