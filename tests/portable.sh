#!/usr/bin/env bash
set -euo pipefail

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
version=$(<"$repo/VERSION")
[[ $("$BASH" "$repo/LinSecGuard.sh" --config /missing-linsecguard-config --version) == "LinSecGuard $version" ]]
help=$("$BASH" "$repo/LinSecGuard.sh" --help)
[[ $help == *'--version'* ]]
if "$BASH" "$repo/LinSecGuard.sh" --version extra; then
    printf 'Version unexpectedly accepted an argument.\n' >&2
    exit 1
fi
printf 'Portable CLI smoke passed.\n'
