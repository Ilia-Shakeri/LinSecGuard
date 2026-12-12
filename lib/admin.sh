record_change() {
    [[ -n $audit_log ]] || return 0
    python3 "$script_dir/lib/change_log.py" "$audit_log" "$1" "$2" "$operation" "$3" "${4-}" ||
        die 'Change audit log failed. Review any recorded start event.'
}

execute() {
    local status=0 change_id="$BASHPID-$RANDOM-$RANDOM" tool=${1##*/}
    printf '  '
    printf '%q ' "$@"
    printf '\n'
    if "$apply"; then
        record_change start "$change_id" "$tool" || return
        "$@" || status=$?
        record_change finish "$change_id" "$tool" "$status" || return
        # systemctl status returns 3 for a known, inactive unit.
        if (( status == 3 )) && [[ $1 == systemctl && $2 == status ]]; then return 0; fi
        if (( status != 0 )); then die "$1 failed (exit $status)"; fi
    else
        record_change plan "$change_id" "$tool"
    fi
}

manage_service() {
    local action=${1-} unit=${2-}
    (( $# == 2 )) || { die 'Use manage service ACTION UNIT.service'; return; }
    case $action in
        status|stop|restart|enable|disable) ;;
        *) die 'Service action must be status, stop, restart, enable, or disable'; return ;;
    esac
    [[ $unit =~ ^[[:alnum:]][[:alnum:]_.@:-]*\.service$ ]] ||
        { die 'Use one exact .service unit name'; return; }
    if "$apply" && [[ $action == stop || $action == restart || $action == disable ]]; then
        require_console || return
    fi
    execute systemctl "$action" --no-pager -- "$unit"
}

require_console() {
    if ! "$local_console" || [[ -n ${SSH_CONNECTION-}${SSH_CLIENT-}${SSH_TTY-} ]]; then
        die 'Run this change from a local console and pass --local-console'
    fi
}

manage_firewall() {
    local action=${1-} protocol=${2-} port=${3-} address
    case $action in
        allow-port|remove-port)
            if (( $# != 3 )) || [[ $protocol != tcp && $protocol != udp ]] || ! valid_port "$port"; then
                die 'Use allow-port or remove-port with tcp|udp and a port from 1 to 65535'
                return
            fi
            if [[ $action == allow-port ]]; then
                execute ufw allow "$port/$protocol"
            else
                if "$apply"; then require_console || return; fi
                execute ufw delete allow "$port/$protocol"
            fi
            ;;
        block-ip)
            (( $# == 2 )) || { die 'Use manage firewall block-ip ADDRESS'; return; }
            if [[ $2 == *%* ]] || ! address=$(python3 -c \
                'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "$2" 2>/dev/null); then
                die 'Use a single IPv4 or IPv6 address and install Python 3'
                return
            fi
            if "$apply"; then require_console || return; fi
            execute ufw prepend deny from "$address"
            ;;
        *) die 'Firewall action must be allow-port, remove-port, or block-ip' ;;
    esac
}

manage_updates() {
    (( $# == 0 )) || { die 'manage updates takes no arguments'; return; }
    if has apt-get; then
        execute apt-get update && execute apt-get upgrade
    elif has dnf5; then
        execute dnf5 --refresh upgrade
    elif has dnf; then
        execute dnf --refresh upgrade
    elif has yum; then
        execute yum upgrade
    else
        die 'No supported package manager found'
    fi
}

manage() {
    local apply=false local_console=false audit_log='' operation
    if [[ ${1-} == --apply ]]; then apply=true; shift; fi
    if [[ ${1-} == --local-console ]]; then local_console=true; shift; fi
    if [[ ${1-} == --audit-log ]]; then
        [[ -n ${2-} ]] || { die '--audit-log requires a path'; return; }
        audit_log=$2
        shift 2
    fi
    (( $# )) || { die 'Choose a manage action. See --help.'; return; }
    operation=$1
    if [[ $operation == service || $operation == firewall ]]; then
        operation+=" ${2-}"
    fi
    if "$apply"; then printf 'Apply:\n'; else printf 'Dry run:\n'; fi
    case $1 in
        service) shift; manage_service "$@" ;;
        firewall) shift; manage_firewall "$@" ;;
        permissions)
            shift
            (( $# == 1 )) && [[ -n $1 ]] ||
                { die 'Use manage permissions FILE'; return; }
            execute python3 "$script_dir/lib/file-mode.py" "$1"
            ;;
        updates) shift; manage_updates "$@" ;;
        *) die 'Choose service, firewall, permissions, or updates. See --help.' ;;
    esac
}
