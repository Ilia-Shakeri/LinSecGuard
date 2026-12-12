# Enterprise adoption plan

## First team

Start with a Linux platform team that maintains Ubuntu and Fedora hosts, already uses configuration management, and has to check for hardening drift. The platform lead owns rollout. Security reviewers own rules and exceptions. Service owners own fixes. The first job is to make post-change checks repeatable and give reviewers evidence they can compare.

Ask the team which checks take time, which alerts they currently ignore, which data may leave a host, and what they would need before scheduling a scan. Validate the same work with two distinct teams before adding a hosted control plane.

## Ordered checkpoints

| Step | Work | Acceptance |
| --- | --- | --- |
| 1 | Define the first buyer and job. | The buyer, operator, use case, and discovery questions are written down. |
| 2 | Run a measured pilot. | Start with a repeatable test-host pilot. A customer pilot needs a willing team and access to a fleet. |
| 3 | Provide a headless fleet entry. | Existing automation can run an unprivileged audit and collect a result. |
| 4 | Keep Lynis optional. | A regular fleet audit works with Lynis present or absent. Its optional report has a separate contract. |
| 5 | Add team policy files. | A versioned file defines severity and which check outcomes fail policy. |
| 6 | Add time-limited exceptions. | Each exception has an owner, reason, and expiry. Exceptions cannot hide missing results. |
| 7 | Track drift. | The tool shows new, fixed, open, and unavailable results. |
| 8 | Keep fleet scans read-only. | Fleet entry points cannot apply host changes. Explicit admin actions can write an audit trail. |
| 9 | Add an export for existing tools. | Export a status summary in a format that can be imported without raw host data. |
| 10 | Control exported data and retention. | Teams can choose exported fields and review an expiry plan before deleting reports. |
| 11 | Publish a support matrix. | Platforms and dependencies are tied to the checks CI actually runs. |
| 12 | Make install and upgrade verifiable. | Validate the package and bill of materials, and prepare signature verification for a public tag. |
| 13 | Show partial results and timeouts. | One slow check has a time limit and the rest of the audit still runs. |
| 14 | Give users a support path. | Document issue and private disclosure routes and what support the project can provide. |
| 15 | Publish pilot evidence. | Record measured test-host results. Publish customer figures only after a real pilot and consent. |

Test, document, commit, and push each checkpoint in order. Record open evidence separately from results. See the [original upgrade roadmap](../ROADMAP.md).

## Pilot recipe

Run `python3 scripts/pilot.py` on a disposable Ubuntu host with systemd and iproute2. The pilot times a quick audit of a clean fixture, seeds one world-writable file, detects it, fixes the file, and reruns the audit. It counts only findings in that controlled scenario. CI runs the same recipe on Ubuntu 22.04 and 24.04.

For a customer pilot, agree on the host scope and data fields first. Record setup time, reviewer-confirmed findings, false positives, and the time from ticket creation to fix. Track the number of hosts and runs behind each result.

See the [measured pilot and customer brief](PILOT.md) for the first two verified environments.

## Fleet collection

Install LinSecGuard on hosts you administer. Run `LinSecGuard.sh fleet --profile quick --one-file-system PATH` from your existing scheduler or configuration manager. It always emits a JSON summary and returns the audit status. A run with status 2 can still contain partial results.

The [Ansible playbook](examples/fleet-audit.yml) uses your inventory group `linsecguard_hosts`, with no privilege escalation or changes to the host. It checks the JSON response and reports the status. CI uses it on localhost. [Ansible command module](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/command_module.html)

Use the built-in checks for scheduled fleet runs. Lynis is an explicit extended scan through the dashboard or `lynis` command. Its hardening index, warnings, and suggestions use a separate report format. Fleet summaries stay comparable with or without Lynis installed. [Lynis operation](OPERATIONS.md#lynis)

## Team policy

Save a fleet summary to a local file, then run `LinSecGuard.sh policy audit.json docs/examples/platform-policy.json`. The [example policy](examples/platform-policy.json) sets severity, whether a finding fails policy, and whether the check must complete. Unlisted checks stay in the audit summary. Policy exit 0 means no failing rule, exit 1 means a finding failed policy, and exit 2 means a required result or valid input was missing. A rule for a check outside the audit profile reports `skipped`.

Add an optional `exceptions` object keyed by check. Each entry needs an `owner`, a `reason`, and an `expires_on` date in `YYYY-MM-DD` form. An exception ends at the start of that date in UTC. It can waive a finding while active. An unavailable check still follows the rule's completeness requirement. Owner and reason stay in the local policy file.

## Drift

Run `LinSecGuard.sh compare --format json before.json after.json` for versioned per-check drift with `new`, `fixed`, `open`, `clear`, or `unavailable`. Compare the same host, path, profile, and filesystem scope. When either run was incomplete, the comparison marks that check unavailable. An unavailable check cannot prove a finding was fixed.

Fleet collection does not call `manage`. For operator-driven host changes, use the separate `manage` command with an explicit apply flag and optional private change log. [Change audit trail](OPERATIONS.md#plan-and-apply)

Run `LinSecGuard.sh export audit.json > audit.csv` to send one row per check to a spreadsheet, dashboard, or data import. The CSV has profile, filesystem scope, check, status, and exit code columns. It carries no host name or raw tool output. CSV is the first export. Customer demand for any other integration still needs a pilot.

Use `export --columns check,status audit.json` to reduce exported fields. Keep reports in a dedicated directory owned by the operator. Name eligible files `linsecguard-audit-ID.json`. Run `retention 30 ./reports` to list regular report files older than 30 days by modification time. Add `--apply` after reviewing the plan. This only affects local files. Set retention separately in any destination system.

Fleet checks have a 60-second limit per check by default. Override with `fleet --timeout SECONDS`. Add the same flag to `audit` for a timed one-off run. Timed JSON uses schema 2 to label timeouts and show whether the report is `complete`, `partial`, or `unavailable`. Older summaries remain readable. The process returns 2 for any incomplete check and keeps results from the remaining checks.
