#!/usr/bin/env bash
set -euo pipefail

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
version=$(<"$repo/VERSION")
[[ $("$BASH" "$repo/LinSecGuard.sh" --config /missing-linsecguard-config --version) == "LinSecGuard $version" ]]
help=$("$BASH" "$repo/LinSecGuard.sh" --help)
[[ $help == *'--version'* ]]
[[ $help == *'Whiptail dashboard'* ]]
[[ $help == *'With no command, open Whiptail'* ]]
fallback=$(printf '9\n' | "$BASH" "$repo/LinSecGuard.sh")
[[ $fallback == *'9) Exit'* ]]
[[ $fallback == "$(printf '9\n' | "$BASH" "$repo/LinSecGuard.sh" menu)" ]]
if "$BASH" "$repo/LinSecGuard.sh" --version extra; then
    printf 'Version unexpectedly accepted an argument.\n' >&2
    exit 1
fi
status=0
"$BASH" "$repo/LinSecGuard.sh" tui </dev/null || status=$?
[[ $status == 2 ]]
status=0
summary=$("$BASH" "$repo/LinSecGuard.sh" audit --format json --profile quick "$repo/tests") || status=$?
[[ $status -le 2 && $summary == '{"schema_version":1,"profile":"quick","filesystem_scope":"all","checks":['* ]]
[[ $summary != *"$repo"* ]]
status=0
fleet=$("$BASH" "$repo/LinSecGuard.sh" fleet --profile quick "$repo/tests") || status=$?
[[ $status -le 2 && $fleet == '{"schema_version":2,"profile":"quick",'*'"report_status":'* ]]
[[ $fleet != *"$repo"* ]]
status=0
doctor=$("$BASH" "$repo/LinSecGuard.sh" --config /missing-linsecguard-config doctor) || status=$?
[[ $status == 2 && $doctor == *'missing or invalid'* ]]
printf 'Portable CLI smoke passed.\n'
