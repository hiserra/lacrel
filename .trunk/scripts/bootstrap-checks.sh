#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
if git config --get core.hooksPath >/dev/null; then
  echo 'Setup stopped: core.hooksPath is configured. Preserve it and integrate .trunk/scripts/pre-commit and pre-push manually.' >&2
  exit 1
fi
hooks_dir=$(git rev-parse --git-path hooks)
mkdir -p "$hooks_dir"
lock="$hooks_dir/.hiserra-checks-install-lock"
mkdir "$lock" 2>/dev/null || { echo 'Setup stopped: another hook installation is active.' >&2; exit 1; }
temporaries=()
cleanup() {
  for file in "${temporaries[@]}"; do rm -f "$file"; done
  rmdir "$lock"
}
trap cleanup EXIT
names=(pre-commit pre-push)
originals=()
for name in "${names[@]}"; do
  hook="$hooks_dir/$name"
  original=absent
  [[ ! -e $hook && ! -L $hook ]] || original=$(git hash-object "$hook")
  if [[ $original != absent ]] && ! cmp -s ".trunk/scripts/$name" "$hook"; then
    echo "Setup stopped: existing $name hook preserved. Chain .trunk/scripts/$name manually and propagate failure." >&2
    exit 1
  fi
  originals+=("$original")
done
command -v trunk >/dev/null || { echo 'Install the Trunk launcher: https://docs.trunk.io/code-quality/overview/getting-started/install' >&2; exit 1; }
trunk install
bash .trunk/scripts/verify-betterleaks.sh
trunk exec betterleaks version
for name in "${names[@]}"; do
  temporary=$(mktemp "$hooks_dir/${name}.install.XXXXXX")
  temporaries+=("$temporary")
  cp ".trunk/scripts/$name" "$temporary"
  chmod +x "$temporary"
done
for i in "${!names[@]}"; do
  hook="$hooks_dir/${names[$i]}"
  current=absent
  [[ ! -e $hook && ! -L $hook ]] || current=$(git hash-object "$hook")
  [[ $current == "${originals[$i]}" ]] || { echo "Setup stopped: ${names[$i]} hook changed during installation; preserved." >&2; exit 1; }
done
for i in "${!names[@]}"; do
  hook="$hooks_dir/${names[$i]}"
  current=absent
  [[ ! -e $hook && ! -L $hook ]] || current=$(git hash-object "$hook")
  [[ $current == "${originals[$i]}" ]] || { echo "Setup stopped: ${names[$i]} hook changed during installation; preserved." >&2; exit 1; }
  mv -f "${temporaries[$i]}" "$hook"
done
echo 'Pinned tooling installed; fail-closed pre-commit and secret-only pre-push hooks enabled.'
