summarize_lynis() {
    local file=$1 format=$2 status=0
    awk -v format="$format" '
        { sub(/\r$/, "") }
        /^hardening_index=/ {
            indices++
            index_value = substr($0, 17)
            if (index_value !~ /^[0-9][0-9]?[0-9]?$/ || index_value + 0 > 100) invalid = 1
        }
        /^lynis_tests_done=/ {
            test_counts++
            tests = substr($0, 18)
            if (tests !~ /^[0-9]+$/ || length(tests) > 8 || tests + 0 == 0) invalid = 1
        }
        /^finish=true$/ { completed++ }
        /^(warning|suggestion)\[\]=/ {
            kind = (substr($0, 1, 1) == "w") ? "warning" : "suggestion"
            counts[kind]++
            id = substr($0, index($0, "=") + 1)
            sub(/[|:].*$/, "", id)
            if (id ~ /^[A-Z][A-Z][A-Z][A-Z]-[0-9][0-9][0-9][0-9]$/ &&
                !seen[kind, id]++) {
                text_ids[kind] = text_ids[kind] (text_ids[kind] == "" ? "" : ", ") id
                json_ids[kind] = json_ids[kind] (json_ids[kind] == "" ? "" : ",") "\"" id "\""
            }
        }
        END {
            if (invalid || indices != 1 || test_counts != 1 || completed != 1) exit 2
            status = (counts["warning"] > 0) ? 1 : 0
            if (format == "json") {
                printf "{\"schema_version\":1,\"source\":\"lynis\",\"hardening_index\":%d,", index_value
                printf "\"tests\":%d,\"warnings\":%d,\"suggestions\":%d,", tests, counts["warning"], counts["suggestion"]
                printf "\"warning_ids\":[%s],\"suggestion_ids\":[%s],\"exit_code\":%d}\n",
                    json_ids["warning"], json_ids["suggestion"], status
            } else {
                printf "Lynis host audit\nHardening index: %d/100\nTests: %d\n", index_value, tests
                printf "Warnings: %d\nSuggestions: %d\n", counts["warning"], counts["suggestion"]
                if (text_ids["warning"] != "") printf "Warning IDs: %s\n", text_ids["warning"]
                if (text_ids["suggestion"] != "") printf "Suggestion IDs: %s\n", text_ids["suggestion"]
            }
            exit (status == 1) ? 10 : 0
        }' 2>/dev/null < "$file" || status=$?
    case $status in
        0) return 0 ;;
        10) return 1 ;;
        *) die 'Lynis report is unreadable, incomplete, or invalid' ;;
    esac
}

run_lynis() (
    local format=$1 work status=0
    has lynis || { die 'Install Lynis or use lynis --report FILE'; return; }
    umask 077
    # Older Lynis versions do not quote the report path when writing it.
    work=$(mktemp -d /tmp/linsecguard-lynis.XXXXXX) || { die 'Could not create a private Lynis workspace'; return; }
    trap 'rm -f -- "$work/local.prf" "$work/lynis.log" "$work/lynis-report.dat"; rmdir -- "$work"' EXIT
    printf 'skip-upgrade-test=yes\n' > "$work/local.prf" || { die 'Could not write the Lynis profile'; return; }

    printf 'Running a local Lynis audit...\n' >&2
    lynis audit system --quick --no-colors --no-plugins \
        --profile "$work/local.prf" --logfile "$work/lynis.log" \
        --report-file "$work/lynis-report.dat" </dev/null >/dev/null 2>&1 || status=$?
    case $status in
        0|78) ;;
        *) die "Lynis audit failed (exit $status)"; return ;;
    esac
    [[ -f $work/lynis-report.dat ]] || { die 'Lynis did not write a report'; return; }
    summarize_lynis "$work/lynis-report.dat" "$format"
)

lynis_command() {
    local format='' file=''
    while (( $# )); do
        case $1 in
            --format)
                if [[ -n $format || ( ${2-} != text && ${2-} != json ) ]]; then
                    die 'Pass --format once with text or json'
                    return
                fi
                format=$2
                ;;
            --report)
                if [[ -n $file || ! -f ${2-} || ! -r ${2-} ]]; then
                    die 'Pass --report once with a readable regular file'
                    return
                fi
                file=$2
                ;;
            *) die 'Use lynis [--report FILE] [--format text|json]'; return ;;
        esac
        shift 2
    done
    if [[ -n $file ]]; then
        summarize_lynis "$file" "${format:-text}"
    else
        run_lynis "${format:-text}"
    fi
}
