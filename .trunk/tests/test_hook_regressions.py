"""Deterministic policy and concurrent-edit checks; tool work is stubbed here."""
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2]


class HookRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hook-regression-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        PATH=f"{self.bin}:{os.environ['PATH']}")
        self.run_cmd("git", "init", "-q")
        self.run_cmd("git", "config", "commit.gpgsign", "false")
        self.run_cmd("git", "config", "core.hooksPath", ".git/hooks")
        shutil.copytree(SOURCE / ".trunk/scripts", self.repo / ".trunk/scripts")
        self.policy = self.repo / ".trunk/trunk.yaml"
        self.policy.write_text("indexed policy\n")
        # A stand-in scanner pinned by its hash; it records any run.
        self.scanner = self.bin / "betterleaks"
        self.scanner.write_text('#!/bin/sh\ntouch "$0.ran"\n')
        self.scanner.chmod(0o755)
        self.env["FAKE_BETTERLEAKS"] = str(self.scanner)
        self.pin(hashlib.sha256(self.scanner.read_bytes()).hexdigest())
        self.run_cmd("git", "add", ".")
        self.tool("trunk", "exit 0\n")

    def pin(self, digest):
        system = {"Linux": "linux", "Darwin": "darwin"}[platform.system()]
        cpu = {"x86_64": "x64", "amd64": "x64", "arm64": "arm64", "aarch64": "arm64"}[platform.machine().lower()]
        (self.repo / ".trunk/betterleaks.sha256").write_text(f"{digest}  {system}_{cpu}\n")

    def run_cmd(self, *args):
        return subprocess.run(args, cwd=self.repo, env=self.env, text=True,
                              capture_output=True, check=True)

    def tool(self, name, body):
        path = self.bin / name
        if name == "trunk":  # Every trunk stub can locate the stand-in scanner.
            body = ('if [[ $* == *"command -v betterleaks"* ]]; then echo "$FAKE_BETTERLEAKS"; exit 0; fi\n'
                    + body)
        path.write_text("#!/usr/bin/env bash\nset -eu\n" + body)
        path.chmod(0o755)

    def check(self):
        return subprocess.run(["bash", ".trunk/scripts/check-commit.sh"],
                              cwd=self.repo, env=self.env, text=True,
                              capture_output=True)

    def bootstrap(self):
        self.run_cmd("git", "config", "--unset", "core.hooksPath")
        return subprocess.run(["bash", ".trunk/scripts/bootstrap-checks.sh"],
                              cwd=self.repo, env=self.env, text=True,
                              capture_output=True)

    def test_scanner_override_environment_is_removed(self):
        for name in ("BETTERLEAKS_CONFIG", "BETTERLEAKS_CONFIG_TOML",
                     "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"):
            self.env[name] = "permissive"
        self.tool("trunk", 'if env | grep -Eq "^(BETTERLEAKS_CONFIG|GITLEAKS_CONFIG)"; then exit 9; fi\n')
        self.assertEqual(self.check().returncode, 0)

    def test_lint_uses_indexed_policy(self):
        self.policy.write_text("unstaged policy\n")
        self.tool("trunk", 'if [[ $1 == check ]]; then grep -qx "indexed policy" .trunk/trunk.yaml; fi\n')
        self.assertEqual(self.check().returncode, 0)

    def test_deleted_index_policy_fails_closed(self):
        self.run_cmd("git", "rm", "--cached", ".trunk/trunk.yaml")
        self.assertNotEqual(self.check().returncode, 0)

    def test_index_change_during_scan_aborts(self):
        self.env["SOURCE_REPO"] = str(self.repo)
        self.env["SOURCE_INDEX"] = str(self.repo / ".git/index")
        self.tool("trunk", '''if [[ $1 == check ]]; then
  printf 'late staged content\n' > "$SOURCE_REPO/late.txt"
  GIT_INDEX_FILE="$SOURCE_INDEX" git -C "$SOURCE_REPO" add late.txt
fi
''')
        self.assertNotEqual(self.check().returncode, 0)

    def test_hook_edit_during_install_is_preserved(self):
        hook = self.repo / ".git/hooks/pre-commit"
        shutil.copyfile(self.repo / ".trunk/scripts/pre-commit", hook)
        self.tool("trunk", '''if [[ $1 == install ]]; then
  printf '#!/bin/sh\nexit 42\n' > .git/hooks/pre-commit
fi
''')
        self.assertNotEqual(self.bootstrap().returncode, 0)
        self.assertEqual(hook.read_text(), "#!/bin/sh\nexit 42\n")

    def test_push_hook_edit_during_install_is_preserved(self):
        hook = self.repo / ".git/hooks/pre-push"
        self.tool("trunk", '''if [[ $1 == install ]]; then
  printf '#!/bin/sh\nexit 42\n' > .git/hooks/pre-push
fi
''')
        self.assertNotEqual(self.bootstrap().returncode, 0)
        self.assertEqual(hook.read_text(), "#!/bin/sh\nexit 42\n")
        self.assertFalse((self.repo / ".git/hooks/pre-commit").exists())

    def test_tampered_scanner_blocks_commit_before_it_runs(self):
        self.pin("0" * 64)
        result = self.check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr)
        self.assertFalse(Path(f"{self.scanner}.ran").exists())

    def test_tampered_scanner_blocks_push(self):
        self.pin("0" * 64)
        result = subprocess.run(["bash", ".trunk/scripts/check-push.sh"], cwd=self.repo,
                                env=self.env, text=True, capture_output=True, input="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr)

    def test_tampered_scanner_stops_bootstrap_before_hooks(self):
        self.pin("0" * 64)
        result = self.bootstrap()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checksum", result.stderr)
        self.assertFalse((self.repo / ".git/hooks/pre-commit").exists())
        self.assertFalse(Path(f"{self.scanner}.ran").exists())

    def test_failed_copy_leaves_installed_hook_intact(self):
        hook = self.repo / ".git/hooks/pre-commit"
        original = (self.repo / ".trunk/scripts/pre-commit").read_bytes()
        hook.write_bytes(original)
        hook.chmod(0o755)
        self.tool("cp", 'printf broken > "${@: -1}"\nexit 1\n')
        self.assertNotEqual(self.bootstrap().returncode, 0)
        self.assertEqual(hook.read_bytes(), original)
        self.assertTrue(os.access(hook, os.X_OK))


if __name__ == "__main__":
    unittest.main()
