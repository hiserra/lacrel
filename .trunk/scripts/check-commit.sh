#!/usr/bin/env bash
set -euo pipefail
fail() { echo "Commit blocked: $* Run: bash .trunk/scripts/bootstrap-checks.sh" >&2; exit 1; }
command -v trunk >/dev/null || fail 'Trunk is missing.'
# Neither scanner may inherit a caller's replacement rule set.
unset BETTERLEAKS_CONFIG BETTERLEAKS_CONFIG_TOML GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
bash .trunk/scripts/verify-betterleaks.sh || fail 'Scanner checksum check failed.'
tree=$(git write-tree)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# Freeze the same index for both checks, including git commit -a's alternate index.
GIT_INDEX_FILE="$scratch/index" git read-tree "$tree"
snapshot="$scratch/tree"
mkdir "$snapshot"
GIT_INDEX_FILE="$scratch/index" git checkout-index --all --ignore-skip-worktree-bits --prefix="$snapshot/"
[[ -f "$snapshot/.trunk/trunk.yaml" ]] || fail 'Indexed Trunk configuration is missing.'
GIT_INDEX_FILE="$scratch/index" trunk exec -- betterleaks git . --pre-commit --staged --redact=100 --no-banner \
  --ignore-gitleaks-allow --gitleaks-ignore-path=/dev/null \
  || fail 'Betterleaks found a secret or could not run.'

# Lint the indexed policy as well as the indexed content.
(
  while read -r variable; do unset "$variable"; done < <(git rev-parse --local-env-vars)
  cd "$snapshot"
  git init -q
  git add --force .
  git -c core.hooksPath=/dev/null -c commit.gpgsign=false \
    -c user.name='Commit checks' -c user.email=checks@example.invalid commit -qm snapshot
  trunk check --all --no-fix --show-existing --ci --index
) || fail 'Lint/secret checks failed or tooling could not run.'
[[ $(git write-tree) == "$tree" ]] || fail 'Index changed during validation; retry the commit.'
