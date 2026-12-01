#!/usr/bin/env bash
# Check the Trunk-installed Betterleaks binary against the release checksum
# pinned in .trunk/betterleaks.sha256, before anything runs it.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
die() { echo "Betterleaks checksum check failed: $*" >&2; exit 1; }
case $(uname -s) in Linux) os=linux ;; Darwin) os=darwin ;; *) die "unsupported OS $(uname -s)." ;; esac
case $(uname -m) in x86_64 | amd64) cpu=x64 ;; arm64 | aarch64) cpu=arm64 ;; *) die "unsupported CPU $(uname -m)." ;; esac
[[ -f .trunk/betterleaks.sha256 ]] || die 'missing .trunk/betterleaks.sha256.'
expected=$(awk -v p="${os}_${cpu}" '$2 == p { print $1 }' .trunk/betterleaks.sha256)
[[ $expected =~ ^[0-9a-f]{64}$ ]] || die "no pinned checksum for ${os}_${cpu}."
# Resolves (and downloads if needed) the binary without executing it.
binary=$(trunk exec -- sh -c 'command -v betterleaks') || die 'Trunk could not resolve betterleaks.'
[[ -f $binary ]] || die 'Trunk could not resolve betterleaks.'
if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$binary" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$binary" | cut -d' ' -f1)
fi
[[ $actual == "$expected" ]] || die "$binary does not match the pinned checksum. Delete it and rerun bootstrap."
