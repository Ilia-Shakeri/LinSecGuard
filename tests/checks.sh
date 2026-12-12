#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir bin tree
for dependency in awk cat dirname find tail; do
    ln -s "$(command -v "$dependency")" "bin/$dependency"
done
cat > mock <<'MOCK'
#!/bin/bash
set -eu
case ${0##*/} in
    sshd)
        [[ $* == '-T' ]] || exit 99
        printf 'permitrootlogin %s\nport 22\nport 2222\n' "${ROOT_LOGIN:-no}"
        ;;
    ufw)
        [[ $* == 'status verbose' ]] || exit 99
        printf 'Status: active\n'
        ;;
    systemctl)
        [[ $* == 'list-units --type=service --state=running --no-pager --plain' ]] || exit 99
        printf 'example.service loaded active running\n'
        ;;
    ss|netstat)
        [[ $* == '-lntup' ]] || exit 99
        printf '%s fixture\n' "${0##*/}"
        exit "${PORT_EXIT:-0}"
        ;;
    journalctl)
        printf '%s\n' 'Failed password for invalid user a.b from 192.0.2.1 port 123 ssh2' \
            'Failed password for axb from 192.0.2.11 port 123 ssh2'
        exit "${JOURNAL_EXIT:-0}"
        ;;
    apt-get)
        [[ $* == '--simulate upgrade' ]] || exit 99
        printf 'APT fixture\n'
        ;;
    dnf)
        [[ $* == '--cacheonly check-update' ]] || exit 99
        exit "${UPDATE_EXIT:-100}"
        ;;
    *) exit 99 ;;
esac
MOCK
chmod +x mock
for tool in sshd ufw systemctl ss netstat journalctl apt-get dnf; do
    ln -s "$work/mock" "bin/$tool"
done

run() {
    local expected=$1 status=0
    shift
    output=$(PATH=$work/bin "$BASH" "$repo/LinSecGuard.sh" "$@" 2>&1) || status=$?
    if [[ $status != "$expected" ]]; then
        printf 'Expected %s, got %s for %s\n%s\n' "$expected" "$status" "$*" "$output" >&2
        exit 1
    fi
}

contains() {
    [[ $output == *"$1"* ]] || { printf 'Missing %s in:\n%s\n' "$1" "$output" >&2; exit 1; }
}

run 0 --help
run 2 help extra
run 2 --config
run 2 bad-command
run 0 menu </dev/null
run 0 menu <<< $'5\n9'
contains 'ss fixture'
run 2 ports extra
PORT_EXIT=3 run 2 ports
rm bin/ss
run 0 ports
contains 'netstat fixture'
rm bin/netstat
run 2 ports
ln -s "$work/mock" bin/ss

printf 'LOG_FILE="$(touch sentinel)"\r\nSSH_PORT="2222"' > cfg
run 0 --config cfg ssh
contains 'SSH port: 2222'
[[ ! -e sentinel ]]
ROOT_LOGIN=yes run 1 --config cfg ssh
printf 'SSH_PORT=2223\n' > cfg
run 1 --config cfg ssh
contains 'omit expected port'
printf 'SSH_PORT=65536\n' > cfg
run 2 --config cfg ssh
printf 'SSH_PORT=22\nSSH_PORT=22\n' > cfg
run 2 --config cfg ssh
printf 'source ./anything\n' > cfg
run 2 --config cfg ssh

run 0 firewall
contains 'Status: active'
run 0 services
contains 'example.service'
run 0 permissions tree
touch 'tree/space name' $'tree/new\nline' ./-target
chmod o+w 'tree/space name' $'tree/new\nline' ./-target
run 1 permissions tree
contains 'space\ name'
contains "new\nline"
run 1 permissions -target
ln -s tree symlink
run 2 permissions symlink
run 2 permissions missing

# Test the journal path on hosts where the unprivileged user cannot read auth files.
if [[ ! -r /var/log/auth.log && ! -r /var/log/secure ]]; then
    run 0 auth user a.b
    contains 'invalid user a.b'
    [[ $output != *axb* ]]
    run 0 auth ip 192.0.2.1
    [[ $output != *192.0.2.11* ]]
    JOURNAL_EXIT=1 run 2 auth
fi

run 0 updates
contains 'APT fixture'
rm bin/apt-get
run 0 updates
UPDATE_EXIT=1 run 2 updates
run 1 audit tree
contains '[updates]'
rm bin/systemctl
run 2 audit tree
contains '[updates]'
printf 'Check fixtures passed.\n'
