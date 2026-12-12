#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir bin tree
export CALLS=$work/calls
export REAL_FIND
REAL_FIND=$(command -v find)
for dependency in awk cat dirname mktemp rm rmdir tail python3 timeout sleep; do
    ln -s "$(command -v "$dependency")" "bin/$dependency"
done
cat > mock <<'MOCK'
#!/bin/bash
set -eu
printf '%s %s\n' "${0##*/}" "$*" >> "$CALLS"
case ${0##*/} in
    find) exec "$REAL_FIND" "$@" ;;
    sshd)
        [[ $* == '-T' ]] || exit 99
        printf 'permitrootlogin %s\nport 22\nport 2222\n' "${ROOT_LOGIN:-no}"
        ;;
    ufw)
        case $* in
            'status verbose') printf 'Status: active\n' ;;
            'allow 443/tcp'|'delete allow 443/tcp'|'prepend deny from 2001:db8::1') ;;
            *) exit 99 ;;
        esac
        ;;
    systemctl)
        case $* in
            'list-units --type=service --state=running --no-pager --plain')
                printf 'example.service loaded active running\n' ;;
            'restart --no-pager -- example.service') exit "${SERVICE_EXIT:-0}" ;;
            'status --no-pager -- example.service') exit "${SERVICE_EXIT:-0}" ;;
            *) exit 99 ;;
        esac
        ;;
    ss|netstat)
        if [[ -n ${PORT_DELAY:-} ]]; then sleep "$PORT_DELAY"; fi
        [[ $* == '-lntup' ]] || exit 99
        printf '%s fixture\n' "${0##*/}"
        exit "${PORT_EXIT:-0}"
        ;;
    journalctl)
        if [[ $* == '--system --no-pager --header' ]]; then
            if [[ ${JOURNAL_EMPTY:-0} == 0 ]]; then printf 'File Path: fixture\n'; fi
            exit 0
        fi
        [[ $* == '--system --no-pager --output=cat --since=24 hours ago -n 5000 --unit=ssh.service --unit=sshd.service' ]] || exit 99
        printf '%s\n' 'Failed password for invalid user a.b from 192.0.2.1 port 123 ssh2' \
            'Failed password for axb from 192.0.2.11 port 123 ssh2'
        exit "${JOURNAL_EXIT:-0}"
        ;;
    apt-get)
        case $* in
            '--simulate upgrade') printf 'APT fixture\n' ;;
            update) exit "${REFRESH_EXIT:-0}" ;;
            upgrade) exit "${UPGRADE_EXIT:-0}" ;;
            *) exit 99 ;;
        esac
        ;;
    dnf)
        [[ $* == '--cacheonly check-update' ]] || exit 99
        exit "${UPDATE_EXIT:-100}"
        ;;
    whiptail)
        case " $* " in
            *' --menu '*)
                if [[ -e $DASHBOARD_STATE ]]; then exit 1; fi
                printf 'permissions' >&3
                ;;
            *' --textbox '*)
                while [[ $1 != --textbox ]]; do shift; done
                report=$(<"$2")
                [[ $report == *'Check exit: 1'* ]]
                printf 'checked' > "$DASHBOARD_STATE"
                ;;
            *) exit 99 ;;
        esac
        ;;
    *) exit 99 ;;
esac
MOCK
chmod +x mock
for tool in find sshd ufw systemctl ss netstat journalctl apt-get dnf; do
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
run 0 doctor
contains 'readable and valid'
contains 'missing (whiptail)'
run 2 --config missing.conf doctor
contains 'missing or invalid'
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

# The fixture must include literal shell syntax, which the config parser must ignore.
# shellcheck disable=SC2016
printf 'LOG_FILE="$(touch sentinel)"\r\nSSH_PORT="2222"' > cfg
run 0 --config cfg ssh
contains 'SSH port: 2222'
[[ ! -e sentinel ]]
ROOT_LOGIN=yes run 1 --config cfg ssh
printf 'SSH_PORT=""\n' > cfg
run 0 --config cfg ssh
printf 'SSH_PORT=2223\n' > cfg
run 1 --config cfg ssh
contains 'omit expected port'
printf 'SSH_PORT=65536\n' > cfg
run 2 --config cfg ssh
printf 'SSH_PORT=22\nSSH_PORT=22\n' > cfg
run 2 --config cfg ssh
printf 'source ./anything\n' > cfg
run 2 --config cfg ssh
mkdir -p clone other/clone
cp "$repo/LinSecGuard.sh" clone/
printf 'SSH_PORT=2222\n' > clone/LinSecGuard.conf
printf 'SSH_PORT=2223\n' > other/clone/LinSecGuard.conf
output=$(CDPATH=$work/other PATH=$work/bin "$BASH" clone/LinSecGuard.sh ssh)
contains 'SSH port: 2222'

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
run 1 permissions --one-file-system -- -target
[[ $(<"$CALLS") == *'find -P ./-target -xdev -type f'* ]]
ln -s tree symlink
run 2 permissions symlink
run 2 permissions symlink///
run 2 permissions missing

printf '%s\n' 'Failed password for invalid user a.b from 192.0.2.1 port 123 ssh2' \
    'Failed password for axb from 192.0.2.11 port 123 ssh2' \
    'Failed password for 01 from 192.0.2.1 port 123 ssh2' \
    'Failed password for 1 from 192.0.2.11 port 123 ssh2' > ./-auth-log
run 0 auth --log-file -auth-log user a.b
contains 'invalid user a.b'
[[ $output != *axb* ]]
run 0 auth --log-file -auth-log ip 192.0.2.1
[[ $output != *192.0.2.11* ]]
run 0 auth --log-file -auth-log user 01
contains 'for 01 from'
[[ $output != *'for 1 from'* ]]
run 2 auth --log-file tree
run 2 auth --log-file
run 2 auth user
run 2 auth name a.b

# Test the journal path on hosts where the unprivileged user cannot read auth files.
if [[ ! -r /var/log/auth.log && ! -r /var/log/secure ]]; then
    run 0 auth user a.b
    contains 'invalid user a.b'
    [[ $output != *axb* ]]
    run 0 auth ip 192.0.2.1
    [[ $output != *192.0.2.11* ]]
    JOURNAL_EXIT=1 run 2 auth
    JOURNAL_EMPTY=1 run 2 auth
fi

run 0 updates
contains 'APT fixture'
printf '' > "$CALLS"
run 0 manage updates
contains 'apt-get update'
contains 'apt-get upgrade'
[[ ! -s $CALLS ]]
REFRESH_EXIT=42 run 2 manage --apply updates
contains 'exit 42'
[[ $(<"$CALLS") == 'apt-get update' ]]
printf '' > "$CALLS"
UPGRADE_EXIT=42 run 2 manage --apply updates
[[ $(<"$CALLS") == $'apt-get update\napt-get upgrade' ]]

printf '' > "$CALLS"
run 2 manage --apply service restart example.service
run 2 manage --apply --local-console service restart --malicious.service
SSH_CONNECTION='192.0.2.1 12000 192.0.2.2 22' run 2 manage --apply --local-console service restart example.service
[[ ! -s $CALLS ]]
run 0 manage --apply --local-console service restart example.service
SERVICE_EXIT=4 run 2 manage --apply --local-console service restart example.service
contains 'exit 4'
SERVICE_EXIT=3 run 0 manage --apply service status example.service
SERVICE_EXIT=4 run 2 manage --apply service status example.service

printf '' > "$CALLS"
run 2 manage --apply firewall allow-port tcp -1
run 2 manage --apply firewall allow-port tcp 65536
run 2 manage --apply firewall block-ip 2001:db8::%eth0
run 2 manage --apply firewall remove-port tcp 443
run 0 manage firewall remove-port tcp 443
contains 'ufw delete allow 443/tcp'
[[ ! -s $CALLS ]]
run 0 manage --apply firewall allow-port tcp 443
run 0 manage --apply --local-console firewall remove-port tcp 443
run 0 manage --apply --local-console firewall block-ip 2001:0db8::1
[[ $(<"$CALLS") == $'ufw allow 443/tcp\nufw delete allow 443/tcp\nufw prepend deny from 2001:db8::1' ]]
run 0 manage --audit-log changes.jsonl firewall allow-port tcp 443
run 0 manage --apply --audit-log changes.jsonl firewall allow-port tcp 443
python3 -c 'import json, sys; plan, start, finish = map(json.loads, open(sys.argv[1]))
assert [item["phase"] for item in (plan, start, finish)] == ["plan", "start", "finish"]
assert start["id"] == finish["id"] and finish["native_exit_code"] == 0
assert finish["operation"] == "firewall allow-port" and "443" not in finish["operation"]' changes.jsonl
ln -s changes.jsonl untrusted.jsonl
printf '' > "$CALLS"
run 2 manage --apply --audit-log untrusted.jsonl firewall allow-port tcp 443
[[ ! -s $CALLS ]]

chmod 0777 ./-target
run 0 manage permissions -target
[[ $(stat -c '%a' ./-target) == 777 ]]
run 0 manage --apply permissions -target
run 0 manage --apply permissions -target
[[ $(stat -c '%a' ./-target) == 775 ]]
ln -s ./-target link
mkfifo pipe
run 2 manage --apply permissions link
run 2 manage --apply permissions pipe
run 2 manage --apply permissions 'symlink/space name'
run 2 manage --apply permissions tree/../-target
chmod 4777 ./-target
run 2 manage --apply permissions -target
[[ $(stat -c '%a' ./-target) == 4777 ]]

rm bin/apt-get
run 0 updates
UPDATE_EXIT=1 run 2 updates
run 1 audit tree
contains '[updates]'
run 1 audit --profile quick tree
[[ $output == *'[services]'*'[permissions]'*'[ports]'* ]]
[[ $output != *'[ssh]'* && $output != *'[updates]'* ]]
run 2 audit --profile invalid tree
run 2 audit --profile
ln -s "$work/mock" bin/lynis
run 0 doctor
contains 'Lynis audit      lynis'
run 1 fleet --profile full tree
contains '"profile":"full"'
[[ $output != *'"check":"lynis"'* && $(<"$CALLS") != *'lynis '* ]]
run 2 fleet --format text tree
PORT_DELAY=3 run 2 fleet --profile quick --timeout 1 tree
contains '"check":"ports","exit_code":2,"detail":"timeout"'
contains '"report_status":"partial"'
printf '%s\n' "$output" > partial.json
run 0 export partial.json
contains 'quick,all,ports,incomplete,2'
run 2 fleet --timeout 0 tree
rm bin/lynis
run 2 audit --format invalid tree
run 2 audit --format text --format json tree
run 1 audit --format json --profile quick tree
python3 -c 'import json, sys; data = json.loads(sys.argv[1]); assert data == {
    "schema_version": 1, "profile": "quick", "filesystem_scope": "all", "checks": [
        {"check": "services", "exit_code": 0},
        {"check": "permissions", "exit_code": 1},
        {"check": "ports", "exit_code": 0},
    ], "exit_code": 1,
}' "$output"
[[ $output != *example.service* && $output != *'space name'* ]]
printf '%s\n' "$output" > before.json
run 0 compare before.json before.json
contains 'No check status changed'
run 0 audit --profile quick --format json ./clone
printf '%s\n' "$output" > after.json
run 1 compare before.json after.json
contains 'permissions: finding -> complete'
run 1 audit --profile quick --one-file-system --format json tree
contains '"filesystem_scope":"single"'
printf '%s\n' "$output" > single.json
run 2 compare before.json single.json
run 2 compare before.json missing.json
printf '{"schema_version":true}\n' > invalid.json
run 2 compare before.json invalid.json
rm bin/systemctl
run 2 audit tree
contains '[updates]'

ln -s "$work/mock" bin/whiptail
run 0 doctor
contains 'Dashboard        whiptail'
export DASHBOARD_STATE=$work/dashboard
printf -v pty_command 'TERM=xterm PATH=%q %q %q tui tree' "$work/bin" "$BASH" "$repo/LinSecGuard.sh"
script -qefc "$pty_command" /dev/null
[[ $(<"$DASHBOARD_STATE") == checked ]]
printf 'Check and admin fixtures passed.\n'
