# LinSecGuard upgrade map

## Portfolio milestones

| Step | Upgrade | Proof |
| --- | --- | --- |
| 1 | CLI version and portable smoke coverage | `de2d27c` tests version and help without a valid config. |
| 2 | Whiptail dashboard | `c39507e` exercises the dashboard with a fixture and tests nonterminal errors. |
| 3 | Quick and full audit profiles | `8b86dd6` checks profile membership, order, and status. |
| 4 | JSON summaries | `8da2dbd` validates the schema and keeps raw host output out of the report. |
| 5 | Offline report compare | `2f98ace` tests unchanged, changed, and invalid snapshots. |
| 6 | Dependency doctor | `cc57360` reports config quality and tool availability. |
| 7 | Single-filesystem scan | `777455f` verifies the find arguments and checks scope during comparison. |
| 8 | Real Whiptail and Fedora 44 CI | `bd4d5a9` adds native coverage. `7fef2f4` fixes menu-redraw detection. |
| 9 | Reproducible archive | `89b18dd` builds twice, compares hashes, and tests a fresh extraction. |
| 10 | Tagged release gate | `908a6be` reuses CI and scans the tracked history before publishing. |

## First rewrite

Each step gets its own test run, documentation update, and commit. Push the commit and verify the remote branch points to it before starting the next step. Record blocked checks and failed gates here.

| Step | Work | Acceptance check | State |
| --- | --- | --- | --- |
| 1. Audit and plan | Read the script, config, README, and license. Record defects and define upgrade gates. | Tracked Bash syntax passed. The map covers all seven checks and three host change risks involving SSH, firewall access, and logs. | Done |
| 2. CLI and check engine | Keep the Bash launcher and menu. Add a noninteractive CLI, read-only checks, plain settings, and explicit results. Replace legacy logging and fix each check. | Bash syntax, help, and menu EOF passed in Git Bash. [Linux fixtures](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48958046099) passed on `c226d35`. | Done |
| 3. Admin workflows | Add explicit commands for services, file modes, UFW rules, and updates. Document SSH and firewall bootstrap through native tools. | [Linux fixtures](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48958337500) passed on `58f6f8f`. They cover arguments, dry runs, errors, console guards, and file types. | Done |
| 4. Test and build gates | Add ShellCheck and native Ubuntu smoke checks to Linux CI. | [Lint, fixtures, and both native jobs](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48958665621) passed on `2a5b57a` after correcting the lint failure on the [first run](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48958496998). | Done |
| 5. Brand and docs | Create an original terminal-shield mark. Rewrite the README and document config, operation, limits, and contribution steps. | Rendered the artwork at 104 pixels on light and dark backgrounds. Checked links and examples. [All hosted jobs](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48958832636) passed on `4bcbba5`. | Done |
| 6. Final review | Score the result, list remaining issues, fix them, and repeat until the evidence supports a score above 95. | [All hosted jobs](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48959064585) passed on `35e688d`. The final checkpoint runs the same gates with the quote-parsing fix. | Fixed journal visibility, trailing-slash symlinks, inactive unit status, config discovery under CDPATH, and legacy Bash quote parsing. |

## Baseline findings

- [CLI]: Menu ignores EOF and skips the port check in slot 5. It can loop or do no work.
- [Config]: Script sources config from the working directory. Running from elsewhere can load the wrong file.
- [Logging]: Login review reuses the app log variable for auth logs. Later log writes and rotation can damage host logs.
- [SSH]: Port edit writes a literal variable and root-login checks miss effective config. Restarts can break access.
- [Firewall]: Rules and activation are ordered poorly, inputs lack bounds, and errors look like success. Remote access can break.
- [Services]: Listing depends on a fragile parser and unchecked command results. Valid services go missing and failed actions look done.
- [Permissions]: A line-based scan breaks on names with newlines and hides scan errors. Reports can miss findings or target the wrong file.
- [Sockets]: Commands needlessly require elevation and a pipeline can hide tool failure. Users get an incomplete inventory.
- [Auth]: Filters treat user input as regex and file detection omits journal-only hosts. Reports can miss or mix events.
- [Updates]: Install runs the refresh command and reports success. Packages stay old.
- [Docs]: The quick start omits constraints and the repo lacks tests. Readers cannot check the claims.

## Score gates

| Area | Points |
| --- | ---: |
| CLI behavior and check accuracy | 25 |
| Host change safety and honest failure handling | 30 |
| Tests, reproducibility, and CI evidence | 25 |
| Documentation, compatibility, and maintainability | 20 |

Use the 100-point total for the final score and divide by ten for the infrastructure and code score. Deduct for unverified acceptance gates and unresolved defects.

The final target is **96/100 (9.6/10)** when the [full workflow](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml?query=branch%3Amain) is green on the final checkpoint.

| Area | Result | Remaining limits |
| --- | ---: | --- |
| CLI behavior and check accuracy | 24/25 | SSH inspection covers defaults. The firewall report selects one installed backend. |
| Host change safety and honest failure handling | 29/30 | The local-console flag depends on the operator's attestation when elevation removes session variables. |
| Tests, reproducibility, and CI evidence | 23/25 | Native host checks cover two Ubuntu versions. DNF/YUM and older Bash runtimes lack native job coverage. |
| Documentation, compatibility, and maintainability | 20/20 | The README, operations guide, and contributor guide document commands, failure modes, and scope. |
