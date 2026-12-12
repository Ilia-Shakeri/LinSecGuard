show_dashboard() (
    local path=${1:-/home} work report choice status
    has whiptail || { die 'Install whiptail, or use the menu command'; return; }
    if [[ ! -t 0 || ! -t 1 || ! -t 2 || ${TERM:-dumb} == dumb ]]; then
        die 'The dashboard needs an interactive terminal. Use audit for scripts.'
        return
    fi

    work=$(mktemp -d) || { die 'Could not create a private dashboard workspace'; return; }
    report=$work/report
    trap 'rm -f -- "$report"; rmdir -- "$work"' EXIT

    while true; do
        status=0
        choice=$(whiptail --title 'LinSecGuard' --cancel-button Exit --output-fd 3 \
            --menu 'Choose a read-only host check' 21 72 9 \
            ssh 'SSH configuration defaults' \
            firewall 'Firewall status and rules' \
            services 'Running services' \
            permissions 'World-writable files' \
            ports 'Listening sockets' \
            auth 'SSH login failures' \
            updates 'Pending package updates' \
            audit 'Full audit' \
            lynis 'Extended host audit (Lynis)' 3>&1 1>&2) || status=$?
        case $status in
            1|255) return 0 ;;
            0) ;;
            *) die "Whiptail menu failed (exit $status)"; return ;;
        esac

        if [[ $choice == lynis ]] && has lynis; then
            printf '\nRunning the local Lynis audit...\n' >&2
        fi
        {
            case $choice in
                permissions) check_permissions "$path" || status=$? ;;
                audit) run_audit "$path" || status=$? ;;
                lynis) check_lynis || status=$? ;;
                ssh|firewall|services|ports|auth|updates) "check_$choice" || status=$? ;;
                *) die 'Dashboard returned an unknown check'; return ;;
            esac
            printf '\nCheck exit: %s\n' "$status"
        } > "$report" 2>&1

        status=0
        whiptail --title "LinSecGuard | $choice" --scrolltext --textbox "$report" 21 72 || status=$?
        case $status in
            0|1|255) ;;
            *) die "Whiptail results failed (exit $status)"; return ;;
        esac
    done
)
