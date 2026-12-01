#!/usr/bin/env bash
set -euo pipefail
fail() { echo "Push blocked: $* Run: bash .trunk/scripts/bootstrap-checks.sh" >&2; exit 1; }
command -v trunk >/dev/null || fail 'Trunk is missing.'
[[ -f .trunk/trunk.yaml ]] || fail 'Trunk configuration is missing.'
unset BETTERLEAKS_CONFIG BETTERLEAKS_CONFIG_TOML GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
bash .trunk/scripts/verify-betterleaks.sh || fail 'Scanner checksum check failed.'
while read -r _local_ref local_oid _remote_ref _remote_oid; do
  [[ $local_oid =~ ^0+$ ]] && continue
  [[ $local_oid =~ ^[0-9a-f]{40,64}$ ]] || fail 'Invalid push object ID.'
  [[ $(git rev-parse --is-shallow-repository) == false ]] || fail 'Fetch full history with git fetch --unshallow.'
  tip=$(git rev-parse --verify "${local_oid}^{commit}") || fail 'Only commit-backed refs are supported.'
  # Scan each pushed tip's full ancestry, including removed secrets and merges.
  trunk exec -- betterleaks git . --log-opts="--full-history --diff-merges=first-parent $tip" \
    --redact=100 --no-banner --ignore-gitleaks-allow --gitleaks-ignore-path=/dev/null \
    || fail 'Betterleaks found a secret or could not run.'
done
