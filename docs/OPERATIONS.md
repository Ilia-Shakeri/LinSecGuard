# Operations

Run `./LinSecGuard.sh` in an interactive terminal to open Whiptail when installed. The launcher falls back to the text menu if Whiptail or a supported terminal is unavailable. Use `menu` to choose the text menu or `tui /path/to/check` to choose the dashboard and set its permission-scan path. The dashboard returns to the menu after each report. Choose Exit or press Esc to leave. [Whiptail manual](https://manpages.debian.org/testing/whiptail/whiptail.1.en.html)

Use `audit --profile quick PATH` for services, file permissions, and listeners. Use `audit --profile full PATH` for all seven checks. With no profile flag, the audit uses `full`.

Use `audit --format json --profile quick PATH` for a versioned summary with check names and exit codes. The summary omits host output, log entries, paths, and host identity. Run the same audit in text mode for details. The audit keeps its normal exit status in either format.

Run `compare before.json after.json` offline to show changed check statuses. Use reports from the same host and path. The comparator checks that the profiles and filesystem scopes match. Comparison returns 0 for equal statuses, 1 for a change, and 2 for invalid or incompatible reports. Python 3 is required.

Add `--one-file-system` to `permissions` or `audit` to keep the file scan on its starting filesystem. This restricts traversal by device, so bind mounts on that device may still appear.

Run `doctor` to check the platform, config, core tools, and optional feature tools before an audit. Exit 2 flags an unsupported platform, invalid config, or missing core tool. An optional tool can be missing while the doctor still exits 0.

## Lynis

Choose **Extended host audit (Lynis)** in the main Whiptail menu or run `./LinSecGuard.sh lynis`. Both use the installed Lynis to check the current host. The wrapper uses the current user's permissions. Lynis can skip privileged checks when run as a regular user. The wrapper disables plugins and Lynis's version lookup, writes raw log and report data to a private temporary directory, and removes those files on exit. [CISOfy Lynis guide](https://cisofy.com/documentation/lynis/)

To keep a raw report for investigation, run Lynis separately. Import a completed report with `./LinSecGuard.sh lynis --report FILE --format json`. The summary exposes only counts, the Lynis hardening index, and recognized test IDs. It uses its own JSON schema and works without Lynis installed. Exit 0 means no warnings in the report, 1 means warnings, and 2 means the scan or input was unusable. Suggestions alone return 0.

## Plan and apply

Add `--audit-log FILE` before an action to append private JSON Lines events. For example, `manage --apply --audit-log ./changes.jsonl permissions FILE` records start and finish around the change. A dry run records a plan. The log stores the operation, tool, correlation ID, timestamp, and native result. It omits targets and raw command output. Use a user-owned private file in a directory you control. A start without a finish means the host state needs review.

Work from a trusted checkout. Read the audit before applying changes. Each invocation targets one service, file, or firewall rule. Package upgrades follow the package manager's own prompts and results.

| Dry run | Effect with `--apply` after `manage` |
| --- | --- |
| `manage service status example.service` | Read detailed systemd unit status. |
| `manage service enable example.service` | Enable the unit at boot. |
| `manage service restart example.service` | Restart the named unit. Use `--local-console` after `--apply`. The same rule covers `stop` and `disable`. |
| `manage permissions './shared file'` | Clear the world-write bit. Requires Python 3 and mounted procfs. Review set-ID files separately. |
| `manage firewall allow-port tcp 443` | Add one UFW allow rule using an explicit protocol. |
| `manage firewall remove-port tcp 443` | Delete the matching UFW allow rule. The rest of the rules still decide access. Use `--local-console`. |
| `manage firewall block-ip 192.0.2.10` | Prepend a UFW source deny for one address. Requires Python 3 and `--local-console`. |
| `manage updates` | Refresh and upgrade with APT, refresh and upgrade with DNF, or upgrade with YUM. Review the native prompt. |

Use the local console flag only when you have console access. The script also rejects these restricted actions when it sees SSH session variables. Elevation tools can remove those variables, so keep console access through the change and verification.

After a firewall change, review `firewall` and verify the intended client can still connect. Review UFW rules in order before undoing a change. Check package manager output after an upgrade. If a command fails, inspect the host state before retrying because native commands can make partial changes.

## SSH and firewall setup

Use your distro's OpenSSH and firewall tools for installation, network policy, daemon configuration, and reboot. Review effective OpenSSH defaults and any connection-specific `Match` rules. When changing SSH access, keep a working session and console, verify the configuration with `sshd -t`, and test a separate connection before closing the original session. [OpenSSH manual](https://man.openbsd.org/sshd.8)

The firewall check uses the first installed tool in this order: UFW, firewalld, nftables, iptables with ip6tables. On a host with multiple firewall tools, inspect the active rules with the host's own tools as well. The write commands use UFW only and leave its activation state as-is.

## Reading reports

The authentication check samples the last 5,000 lines of a readable auth file, or the last 5,000 entries from the SSH system journal units over 24 hours. An empty match list describes only that sample. Use `auth --log-file FILE` with an exported plain-text log to review another period. [journalctl manual](https://www.freedesktop.org/software/systemd/man/255/journalctl.html)

The service status command treats systemd's known inactive state as a completed query. Check the printed state before making a change. [systemctl manual](https://www.freedesktop.org/software/systemd/man/256/systemctl.html)
