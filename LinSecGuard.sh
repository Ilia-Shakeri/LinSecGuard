#!/usr/bin/env bash

set -o pipefail
export LC_ALL=C

die() {
    printf 'Error: %s\n' "$*" >&2
    return 2
}

has() { command -v "$1" >/dev/null 2>&1; }

dashboard_terminal() {
    [[ -t 0 && -t 1 && -t 2 && ${TERM:-dumb} != dumb ]]
}

valid_port() {
    [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 ))
}

load_config() {
    local file=$1 line key value number=0 seen_port=false
    SSH_PORT=
    [[ -f $file && -r $file ]] || { die "Cannot read config: $file"; return; }
    while IFS= read -r line || [[ -n $line ]]; do
        (( number += 1 ))
        line=${line%$'\r'}
        [[ $line =~ ^[[:blank:]]*(#.*)?$ ]] && continue
        if [[ ! $line =~ ^[[:blank:]]*([A-Z_]+)=(.*)$ ]]; then
            die "Invalid config line $number"
            return
        fi
        key=${BASH_REMATCH[1]}
        value=${BASH_REMATCH[2]}
        if [[ $value == \"*\" ]]; then
            value=${value#\"}
            value=${value%\"}
        fi
        case $key in
            SSH_PORT)
                if "$seen_port" || { [[ -n $value ]] && ! valid_port "$value"; }; then
                    die "Invalid or repeated SSH_PORT on line $number"
                    return
                fi
                SSH_PORT=$value
                seen_port=true
                ;;
            LOG_FILE) ;; # Accept older configs. Reports use stdout and stderr.
            *) die "Unknown config key on line $number: $key"; return ;;
        esac
    done < "$file"
}

check_ssh() {
    local sshd settings key value root='' port_match=false
    sshd=$(type -P sshd) || { die 'sshd is unavailable'; return; }
    settings=$("$sshd" -T) || { die 'Could not read effective SSH defaults'; return; }
    while read -r key value; do
        case $key in
            permitrootlogin) root=$value ;;
            port)
                printf 'SSH port: %s\n' "$value"
                [[ $value == "$SSH_PORT" ]] && port_match=true
                ;;
        esac
    done <<< "$settings"
    [[ -n $root ]] || { die 'sshd did not report PermitRootLogin'; return; }
    printf 'PermitRootLogin: %s\n' "$root"
    [[ $root == no ]] || printf 'Finding: SSH defaults allow a form of root login.\n'
    if [[ -n $SSH_PORT ]] && ! "$port_match"; then
        printf 'Finding: SSH defaults omit expected port %s.\n' "$SSH_PORT"
        return 1
    fi
    [[ $root == no ]]
}

check_firewall() {
    if has ufw; then
        printf 'UFW status\n'
        ufw status verbose || { die 'UFW status failed'; return; }
    elif has firewall-cmd; then
        printf 'firewalld status\n'
        firewall-cmd --list-all-zones || { die 'firewalld status failed'; return; }
    elif has nft; then
        printf 'nftables rules\n'
        nft list ruleset || { die 'nftables status failed'; return; }
    elif has iptables && has ip6tables; then
        printf 'iptables IPv4 and IPv6 filter rules\n'
        iptables -S || { die 'IPv4 filter status failed'; return; }
        ip6tables -S || { die 'IPv6 filter status failed'; return; }
    else
        die 'No supported firewall status tool found'
    fi
}

check_services() {
    has systemctl || { die 'systemctl is unavailable'; return; }
    systemctl list-units --type=service --state=running --no-pager --plain ||
        die 'Could not list running services'
}

print_writable_files() {
    local entry found=0
    while IFS= read -r -d '' entry; do
        printf 'Finding: mode %s, file %q\n' "${entry%% *}" "${entry#* }"
        found=1
    done
    return "$found"
}

check_permissions() {
    local path=${1:-/home} scan_status
    local -a find_scope=()
    if [[ ${2-} == single ]]; then find_scope=(-xdev); fi
    [[ $path == /* ]] || path=./$path
    while [[ $path != / && $path == */ ]]; do path=${path%/}; done
    [[ ! -L $path && -e $path ]] || { die "Path is missing or is a symlink: $path"; return; }
    find -P "$path" "${find_scope[@]}" -type f -perm -0002 -printf '%m %p\0' | print_writable_files
    scan_status=("${PIPESTATUS[@]}")
    (( scan_status[0] == 0 )) || { die 'Permission scan was incomplete'; return; }
    (( scan_status[1] == 0 )) || return 1
    printf 'No world-writable regular files found.\n'
}

permissions_command() {
    local scope=all
    if [[ ${1-} == --one-file-system ]]; then scope=single; shift; fi
    if [[ ${1-} == -- ]]; then shift; fi
    (( $# <= 1 )) || { die 'permissions accepts one scan path'; return; }
    check_permissions "${1:-/home}" "$scope"
}

check_ports() {
    if has ss; then
        ss -lntup || die 'ss could not list listening sockets'
    elif has netstat; then
        netstat -lntup || die 'netstat could not list listening sockets'
    else
        die 'Install iproute2 (ss) or net-tools (netstat) to list listening sockets'
    fi
}

read_auth() {
    local file=$1 headers
    if [[ -n $file ]]; then
        tail -n 5000 -- "$file"
    elif [[ -f /var/log/auth.log && -r /var/log/auth.log ]]; then
        tail -n 5000 -- /var/log/auth.log
    elif [[ -f /var/log/secure && -r /var/log/secure ]]; then
        tail -n 5000 -- /var/log/secure
    elif has journalctl; then
        headers=$(journalctl --system --no-pager --header) || return 2
        [[ -n $headers ]] || return 2
        journalctl --system --no-pager --output=cat --since='24 hours ago' -n 5000 \
            --unit=ssh.service --unit=sshd.service
    else
        return 2
    fi
}

check_auth() {
    local output file=''
    if [[ ${1-} == --log-file ]]; then
        if (( $# < 2 )) || [[ ! -f $2 || ! -r $2 ]]; then
            die '--log-file requires a readable regular file'
            return
        fi
        file=$2
        shift 2
    fi
    if (( $# != 0 )) && { (( $# != 2 )) || [[ ( $1 != user && $1 != ip ) || ! $2 ]]; }; then
        die 'Use auth [--log-file FILE] [user|ip VALUE]'
        return
    fi
    if ! output=$(read_auth "$file" | LS_GUARD_FILTER=${2-} awk -v mode="${1-}" '
        match($0, /(^|[[:space:]])Failed password for (invalid user )?/) {
            entry = substr($0, RSTART + RLENGTH)
            split(entry, fields, /[[:space:]]+/)
            filter = "#" ENVIRON["LS_GUARD_FILTER"]
            if (fields[2] == "from" && fields[3] != "" &&
                (mode == "" || (mode == "user" && "#" fields[1] == filter) ||
                (mode == "ip" && "#" fields[3] == filter))) {
                gsub(/[[:cntrl:]]/, "?", $0)
                print
            }
        }' | tail -n 10); then
        die 'Could not read SSH authentication events'
        return
    fi
    printf '%s\n' "${output:-No matching SSH password failures in the accessible sample.}"
}

check_updates() {
    local manager status=0
    if has apt-get; then
        printf 'APT simulation using local metadata\n'
        apt-get --simulate upgrade || die 'APT simulation failed'
        return
    fi
    local check_command='check-update'
    if has dnf5; then
        manager=dnf5
        check_command='check-upgrade'
    elif has dnf; then
        manager=dnf
    elif has yum; then
        manager=yum
    else
        die 'No supported package manager found'
        return
    fi
    printf '%s update check using cached metadata\n' "$manager"
    "$manager" --cacheonly "$check_command" || status=$?
    case $status in
        0|100) return 0 ;;
        *) die "$manager update check failed (exit $status)" ;;
    esac
}

run_audit_check() {
    local check=$1 path=$2 scope=$3 deadline=$4
    if [[ -n $deadline ]]; then
        local -a arguments=("$check")
        if [[ $check == permissions ]]; then
            if [[ $scope == single ]]; then arguments+=(--one-file-system); fi
            arguments+=(-- "$path")
        fi
        timeout --kill-after=5s "${deadline}s" "$BASH" "$script_dir/LinSecGuard.sh" \
            --config "$config" "${arguments[@]}"
    elif [[ $check == permissions ]]; then
        check_permissions "$path" "$scope"
    else
        "check_$check"
    fi
}

run_audit() {
    local check status result=0 profile=${2:-full} format=${3:-text} separator=''
    local path=${1:-/home} scope=${4:-all} deadline=${5-}
    local version=1 detail completed=0 report_status=complete
    local -a checks
    case $profile in
        quick) checks=(services permissions ports) ;;
        full) checks=(ssh firewall services permissions ports auth updates) ;;
        *) die 'Audit profile must be quick or full'; return ;;
    esac
    if [[ -n $deadline ]]; then
        has timeout || { die 'GNU timeout is required for timed audits'; return; }
        version=2
    fi
    if [[ $format == json ]]; then
        printf '{"schema_version":%d,"profile":"%s","filesystem_scope":"%s","checks":[' "$version" "$profile" "$scope"
    fi
    for check in "${checks[@]}"; do
        status=0
        if [[ $format == json ]]; then
            run_audit_check "$check" "$path" "$scope" "$deadline" >/dev/null 2>&1 || status=$?
        else
            printf '\n[%s]\n' "$check"
            run_audit_check "$check" "$path" "$scope" "$deadline" || status=$?
        fi
        case $status in
            0) detail=complete ;;
            1) detail=finding ;;
            124) detail=timeout; status=2 ;;
            *) detail=incomplete; status=2 ;;
        esac
        if [[ $format == json ]]; then
            printf '%s{"check":"%s","exit_code":%d' "$separator" "$check" "$status"
            if (( version == 2 )); then printf ',"detail":"%s"' "$detail"; fi
            printf '}'
            separator=,
        elif [[ $detail == timeout ]]; then
            printf 'Error: %s exceeded its %s second limit.\n' "$check" "$deadline" >&2
        fi
        if (( status < 2 )); then (( completed += 1 )); fi
        if (( status > result )); then result=$status; fi
    done
    if [[ $format == json ]]; then
        printf '],"exit_code":%d' "$result"
        if (( version == 2 )); then
            if (( completed == 0 )); then
                report_status=unavailable
            elif (( result == 2 )); then
                report_status=partial
            fi
            printf ',"report_status":"%s"' "$report_status"
        fi
        printf '}\n'
    fi
    return "$result"
}

audit_command() {
    local default_deadline=$1 profile='' format='' scope=all deadline=''
    shift
    while (( $# )); do
        case $1 in
            --profile)
                if [[ -n $profile || ( ${2-} != quick && ${2-} != full ) ]]; then
                    die 'Pass --profile once with quick or full'
                    return
                fi
                profile=$2
                shift 2
                ;;
            --format)
                if [[ -n $format || ( ${2-} != text && ${2-} != json ) ]]; then
                    die 'Pass --format once with text or json'
                    return
                fi
                format=$2
                shift 2
                ;;
            --one-file-system)
                [[ $scope == all ]] || { die 'Pass --one-file-system only once'; return; }
                scope=single
                shift
                ;;
            --timeout)
                if [[ -n $deadline || ! ${2-} =~ ^[1-9][0-9]{0,2}$ ]] || (( 10#$2 > 900 )); then
                    die 'Pass --timeout once with 1 to 900 seconds'
                    return
                fi
                deadline=$2
                shift 2
                ;;
            --) shift; break ;;
            --*) die "Unknown audit option: $1"; return ;;
            *) break ;;
        esac
    done
    (( $# <= 1 )) || { die 'audit accepts one scan path'; return; }
    run_audit "${1:-/home}" "${profile:-full}" "${format:-text}" "$scope" "${deadline:-$default_deadline}"
}

usage() {
    cat <<'HELP'
Usage: LinSecGuard.sh [--config FILE] [COMMAND]

With no command, open Whiptail in a supported terminal when installed.
Otherwise open the text menu.

Commands
  menu                  Interactive text menu
  tui [PATH]            Whiptail dashboard (optional)
  ssh                   Inspect effective SSH defaults
  firewall              Show firewall rules or status
  services              List running systemd services
  permissions [--one-file-system] [PATH]
                        Find world-writable files (default /home)
  ports                 List local TCP and UDP listening sockets
  auth [--log-file FILE] [user|ip VALUE]
                        Show up to 10 matching SSH password failures
  updates               Check for updates using local package metadata
  audit [--profile quick|full] [--format text|json] [--one-file-system] [--timeout SECONDS] [PATH]
                        Run a quick scan or all seven checks (default)
  fleet [--profile quick|full] [--one-file-system] [--timeout SECONDS] [PATH]
                        Run a headless, read-only audit and emit JSON
  compare [--format text|json] BEFORE AFTER
                        Show drift between JSON summaries (Python 3)
  policy REPORT RULES   Evaluate a fleet summary against a policy (Python 3)
  export [--columns LIST] REPORT
                        Export selected fleet summary columns (Python 3)
  retention [--apply] DAYS DIRECTORY
                        Review or expire local report files (Python 3)
  doctor                Check config and tool availability
  lynis [--report FILE] [--format text|json]
                        Run Lynis locally or summarize an existing Lynis report
  help                  Show this help
  --version             Show the installed version

Changes (dry run unless --apply is passed)
  Add --audit-log FILE before the action to record change events locally.
  manage [--apply] [--local-console] service ACTION UNIT.service
  manage [--apply] [--local-console] firewall allow-port|remove-port tcp|udp PORT
  manage [--apply] [--local-console] firewall block-ip ADDRESS
  manage [--apply] permissions FILE
  manage [--apply] updates

Check exit codes: 0 completed, 1 findings, 2 incomplete or invalid use.
HELP
}

check_lynis() {
    # shellcheck source=lib/lynis.sh
    source "$script_dir/lib/lynis.sh" || { die 'Could not load the Lynis integration'; return; }
    lynis_command "$@"
}

menu() {
    local selection path status
    while true; do
        printf '\nLinSecGuard\n 1) SSH          2) Firewall    3) Services\n'
        printf ' 4) Permissions  5) Sockets     6) Failed SSH logins\n'
        printf ' 7) Updates      8) Full audit  9) Exit\nChoice: '
        IFS= read -r selection || return 0
        status=0
        case $selection in
            1) check_ssh || status=$? ;;
            2) check_firewall || status=$? ;;
            3) check_services || status=$? ;;
            4)
                printf 'Path [/home]: '
                IFS= read -r path || return 0
                check_permissions "$path" || status=$?
                ;;
            5) check_ports || status=$? ;;
            6) check_auth || status=$? ;;
            7) check_updates || status=$? ;;
            8) run_audit || status=$? ;;
            9) return 0 ;;
            *) printf 'Choose a number from 1 to 9.\n'; continue ;;
        esac
        printf 'Check exit: %s\n' "$status"
    done
}

main() {
    local script_dir config subcommand default_open=false
    if (( BASH_VERSINFO[0] < 4 )); then die 'Bash 4 or newer is required'; return; fi
    script_dir=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || return 2
    config=$script_dir/LinSecGuard.conf
    if [[ ${1-} == --config ]]; then
        (( $# >= 2 )) || { die '--config requires a path'; return; }
        config=$2
        shift 2
    fi
    if (( $# )); then
        subcommand=$1
        shift
    else
        subcommand=menu
        default_open=true
    fi
    if [[ $subcommand == help || $subcommand == --help || $subcommand == -h ]]; then
        (( $# == 0 )) || { die 'help takes no arguments'; return; }
        usage
        return
    fi
    if [[ $subcommand == --version || $subcommand == version ]]; then
        (( $# == 0 )) || { die 'version takes no arguments'; return; }
        local version
        IFS= read -r version < "$script_dir/VERSION" || { die 'Could not read VERSION'; return; }
        printf 'LinSecGuard %s\n' "${version%$'\r'}"
        return
    fi
    if [[ $subcommand == compare ]]; then
        has python3 || { die 'Install Python 3 to compare summaries'; return; }
        python3 "$script_dir/lib/compare.py" "$@"
        return
    fi
    if [[ $subcommand == policy ]]; then
        (( $# == 2 )) || { die 'policy needs a report and a policy file'; return; }
        has python3 || { die 'Install Python 3 to evaluate a policy'; return; }
        python3 "$script_dir/lib/policy.py" "$@"
        return
    fi
    if [[ $subcommand == export || $subcommand == retention ]]; then
        has python3 || { die 'Install Python 3 to use report tools'; return; }
        if [[ $subcommand == export ]]; then
            python3 "$script_dir/lib/export.py" "$@"
        else
            python3 "$script_dir/lib/report_store.py" "$@"
        fi
        return
    fi
    if [[ $subcommand == doctor ]]; then
        (( $# == 0 )) || { die 'doctor takes no arguments'; return; }
        # shellcheck source=lib/doctor.sh
        source "$script_dir/lib/doctor.sh" || { die 'Could not load diagnostics'; return; }
        run_doctor "$config"
        return
    fi
    if [[ $subcommand == lynis ]]; then
        check_lynis "$@"
        return
    fi
    load_config "$config" || return 2
    if "$default_open" && has whiptail && dashboard_terminal; then subcommand=tui; fi
    case $subcommand in
        menu|ssh|firewall|services|ports|updates)
            (( $# == 0 )) || { die "$subcommand takes no arguments"; return; }
            if [[ $subcommand == menu ]]; then menu; else "check_$subcommand"; fi
            ;;
        permissions) permissions_command "$@" ;;
        audit) audit_command '' "$@" ;;
        fleet) audit_command 60 --format json "$@" ;;
        auth) check_auth "$@" ;;
        tui)
            (( $# <= 1 )) || { die 'tui accepts one path'; return; }
            # shellcheck source=lib/tui.sh
            source "$script_dir/lib/tui.sh" || { die 'Could not load the dashboard'; return; }
            show_dashboard "$@"
            ;;
        manage)
            # shellcheck source=lib/admin.sh
            source "$script_dir/lib/admin.sh" || { die 'Could not load admin commands'; return; }
            manage "$@"
            ;;
        *) die "Unknown command: $subcommand. See --help." ;;
    esac
}

main "$@"
