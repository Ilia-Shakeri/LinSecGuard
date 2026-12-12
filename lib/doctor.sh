show_tool() {
    local label=$1 candidate
    shift
    for candidate in "$@"; do
        if has "$candidate"; then
            printf '  %-16s %s\n' "$label" "$candidate"
            return 0
        fi
    done
    printf '  %-16s missing (%s)\n' "$label" "$*"
    return 1
}

run_doctor() {
    local config=$1 result=0 tool
    printf 'LinSecGuard doctor\nBash %s\n' "$BASH_VERSION"
    case $OSTYPE in
        linux*) printf 'Platform         Linux\n' ;;
        *) printf 'Platform         Linux required\n'; result=2 ;;
    esac
    if load_config "$config" >/dev/null 2>&1; then
        printf 'Config           readable and valid\n'
    else
        printf 'Config           missing or invalid\n'
        result=2
    fi

    printf '\nCore tools\n'
    for tool in awk cat find tail; do show_tool "$tool" "$tool" || result=2; done

    printf '\nFeature tools\n'
    show_tool SSH sshd || :
    show_tool Firewall ufw firewall-cmd nft iptables || :
    show_tool Services systemctl || :
    show_tool Listeners ss netstat || :
    show_tool Journal journalctl || :
    show_tool Updates apt-get dnf5 dnf yum || :
    show_tool Dashboard whiptail || :
    show_tool 'Lynis audit' lynis || :
    show_tool 'Compare & admin' python3 || :
    printf '\nTool presence only. Audit a host to test its data access.\n'
    return "$result"
}
