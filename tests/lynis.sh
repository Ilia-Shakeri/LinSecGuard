#!/usr/bin/env bash
set -euo pipefail

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -f -- "$work/lynis" "$work/awk" "$work/input" "$work/clean" "$work/bad" "$work/path"; rmdir -- "$work"' EXIT

printf '%s\r\n' 'hardening_index=78' 'lynis_tests_done=171' \
    'hostname=private-gateway.invalid' \
    'warning[]=AUTH-1234:1|private warning text' \
    'warning[]=AUTH-1234|another warning' \
    'suggestion[]=FILE-4567|private file path' \
    'suggestion[]=private-gateway.invalid|unrecognized id' 'finish=true' > "$work/input"
printf '%s\n' 'hardening_index=100' 'lynis_tests_done=171' 'finish=true' > "$work/clean"

run() {
    local expected=$1 status=0
    shift
    output=$("$BASH" "$repo/LinSecGuard.sh" lynis "$@" 2>&1) || status=$?
    if [[ $status != "$expected" ]]; then
        printf 'Expected status %s, got %s.\n%s\n' "$expected" "$status" "$output" >&2
        exit 1
    fi
}

run 1 --report "$work/input"
[[ $output == *'Hardening index: 78/100'*'Warnings: 2'*'Suggestions: 2'* ]]
[[ $output == *'Warning IDs: AUTH-1234'* && $output != *'AUTH-1234, AUTH-1234'* ]]
[[ $output != *private* ]]
run 1 --format json --report "$work/input"
[[ $output == '{"schema_version":1,"source":"lynis","hardening_index":78,"tests":171,"warnings":2,"suggestions":2,"warning_ids":["AUTH-1234"],"suggestion_ids":["FILE-4567"],"exit_code":1}' ]]
run 0 --report "$work/clean"
run 2 --report
run 2 --report "$work"
run 2 --format csv
printf '%s\n' 'hardening_index=101' 'lynis_tests_done=171' 'finish=true' > "$work/bad"
run 2 --report "$work/bad"
printf '%s\n' 'hardening_index=0' 'lynis_tests_done=171' > "$work/bad"
run 2 --report "$work/bad"

cat > "$work/lynis" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ $# == 11 && $1 == audit && $2 == system && $3 == --quick &&
   $4 == --no-colors && $5 == --no-plugins && $6 == --profile &&
   $8 == --logfile && ${10} == --report-file ]]
[[ $(<"$7") == 'skip-upgrade-test=yes' ]]
[[ ${7%/*} == "${9%/*}" && ${7%/*} == "${11%/*}" ]]
printf '%s' "${7%/*}" > "$LYNIS_TEST_PATH"
printf 'private raw log\n' > "$9"
printf 'private raw stdout\n'
printf 'private raw stderr\n' >&2
cat -- "$LYNIS_TEST_REPORT" > "${11}"
exit "${LYNIS_TEST_EXIT:-0}"
MOCK
chmod +x "$work/lynis"
export LYNIS_TEST_PATH=$work/path LYNIS_TEST_REPORT=$work/input
PATH=$work:$PATH LYNIS_TEST_EXIT=78 run 1 --format json
[[ $output == *'"warning_ids":["AUTH-1234"]'* && $output != *private* ]]
[[ ! -e $(<"$LYNIS_TEST_PATH") ]]
PATH=$work:$PATH LYNIS_TEST_EXIT=64 run 2
[[ $output == *'Lynis audit failed (exit 64)'* && $output != *private* ]]
[[ ! -e $(<"$LYNIS_TEST_PATH") ]]

printf '#!/usr/bin/env bash\nexit 1\n' > "$work/awk"
chmod +x "$work/awk"
PATH=$work:$PATH run 2 --report "$work/clean"
printf 'Lynis fixtures passed.\n'
