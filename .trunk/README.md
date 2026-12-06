# Local lint and secret checks

Install the [Trunk launcher](https://docs.trunk.io/code-quality/overview/getting-started/install), then run:

```sh
bash .trunk/scripts/bootstrap-checks.sh
```

Bootstrap installs the pinned Trunk 1.29.0, ShellCheck 0.11.0, Betterleaks 1.10.1,
and exact Trunk plugin commit from `.trunk/trunk.yaml`. Linux and macOS on
x86-64 and ARM64 are configured. Downloads need network access and writable
caches. No account or provider credentials are needed. Live credential
validation is disabled.

Trunk does not verify the Betterleaks download, so bootstrap and both hooks run
`.trunk/scripts/verify-betterleaks.sh` before Betterleaks runs. It compares the
installed binary with the release checksum pinned per platform in
`.trunk/betterleaks.sha256` and blocks on a mismatch. When you change the
Betterleaks version in `trunk.yaml`, update that file from the release's
`checksums.txt` (hash the extracted `betterleaks` binary, not the archive).

Run bootstrap in every clone. It installs fail-closed `pre-commit` and secret-only
`pre-push` hooks without setting `core.hooksPath`. Any custom hook or
configured hooks path stops setup before hooks change. Chain
`bash .trunk/scripts/pre-commit` and `bash .trunk/scripts/pre-push` from an
existing hook manager and propagate failures; forward Git's pre-push standard
input to the latter. Do not run `trunk git-hooks sync`: it changes hook management,
and its generated wrapper skips checks if `.trunk` is absent.

Bootstrap serializes its own installers, prepares executable hooks in temporary
files beside the destinations, and atomically renames each into place. It
rechecks original hook contents after tool installation and immediately before
replacement. Copy/chmod failures leave the installed hook intact. An interrupted
installer may leave `.git/hooks/.hiserra-checks-install-lock`; remove that empty
directory only after confirming no installer is running, then rerun bootstrap.

## What blocks a commit

The hook scans staged additions with pinned Betterleaks using
`git . --pre-commit --staged --redact=100 --no-banner`, with inline allow comments
and ignore files disabled. Both checks discard the four supported Betterleaks/
Gitleaks configuration environment overrides. Findings are redacted. It freezes
the index into a private index and exports it with `git checkout-index`, then
runs this in a temporary repository with the **indexed** Trunk configuration:

```sh
trunk check --all --no-fix --show-existing --ci --index
```

A temporary commit gives Trunk the baseline it needs, including for the first
commit. It does not create commits in the real repository. Snapshots are removed
on exit. The real index and working files are never rewritten. Unstaged edits
cannot hide staged findings or create irrelevant lint failures. ShellCheck covers
shell scripts; Betterleaks checks snapshot files recognized by Trunk. Add pinned
app linters when an app exists. Missing Trunk, configuration, scanner or lint
tooling blocks with a setup message. Tool versions have not changed.
Deleting the indexed policy blocks the commit; unstaged policy edits cannot
replace it for the lint step. The staged-secret scan runs `trunk exec` in the
real checkout, so it uses the working-tree tool definition in `trunk.yaml`;
the checksum check still pins which Betterleaks binary runs. If the real index tree changes during validation, the hook aborts
and asks for a retry.

## What blocks a push

The pre-push hook scans the full reachable file history of each pushed commit
tip with pinned Betterleaks, including secrets committed then removed and merge
resolutions. It reads Git's pushed object IDs from standard input, so unrelated
local refs are not scanned. New branches, existing branches, force pushes, and
commit-backed annotated tags use the same scan. Deletions need no scan.

Findings and tool failures block the push. Shallow repositories must fetch full
history; refs that do not resolve to commits are rejected. Scanner environment
overrides, inline allow comments, and ignore files cannot suppress this check.
No lint runs on push; lint remains at pre-commit.

## Limits

Pre-commit checks ordinary local commits; pre-push checks file history imported
through cherry-picks, rebases, merges, and other paths that bypass pre-commit.
Git's `--no-verify`, configuration changes, editing scripts, or removing hooks
can bypass local checks. Required CI/server controls remain necessary.

Rules do not recognize every secret format. Commit/tag messages, LFS contents
and submodule repositories are outside this check. Binary/encoded content follows
Betterleaks' default limits. `BETTERLEAKS_CONFIG`, `BETTERLEAKS_CONFIG_TOML`,
`GITLEAKS_CONFIG`, and `GITLEAKS_CONFIG_TOML` are cleared by the hooks and linter
command. Keep setup files
in the current checkout. Local hooks do not provide server enforcement.
The `checks` job in `.github/workflows/ci.yml` runs this Trunk configuration
and a full-history secret scan on every push and pull request. Make it a
required status check when branch protection is set up. Changing
`.trunk/trunk.yaml` changes the CI lint too.

Avoid concurrent staging or manual hook edits during commit/bootstrap. The
index comparison catches changes made during validation, not a change after
the final comparison before Git records the tree. Hook replacement is atomic,
but external hook managers do not participate in bootstrap's lock: an edit
after its final ownership check can still race replacement. These are local
coordination safeguards, not tamper-proof security boundaries.

## Verification

```sh
python3 .trunk/tests/test_commit_checks.py
python3 .trunk/tests/test_hook_regressions.py
python3 .trunk/tests/test_push_checks.py
trunk check --all --no-fix --show-existing --ci --index
```

Tests use temporary repositories, real pinned tools and synthetic non-secret
fixtures. They cover initial/clean/deletion commits, secrets and lint errors
hidden by unstaged edits, clean staged content with unstaged errors, partial
staging, `git commit -a`, environment overrides, missing tools, hook migration,
repeat bootstrap, indexed-policy changes/deletion, concurrent index/hook edits,
copy failure, and preserving custom hooks and hooks paths. Git test configuration
is isolated from global signing/hooks settings. Push tests use an isolated local
bare remote, never a hosted remote. They cover removed secrets, tags, clean refs, deletions,
and scanner failures. Unrestricted
working-tree scans include untracked files; browser profiles can produce
secret-pattern matches. Do not commit those artifacts.
