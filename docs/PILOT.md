# Controlled fleet pilot

The pilot ran on two disposable GitHub runners at revision `75ae596`. Each ran the same script. It measured a clean quick audit, an audit with one seeded world-writable file, and a clean audit after the script fixed that file.

| Environment | Clean audit | Audit with finding | After fix | Seed found | Clean runs with findings |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ubuntu 22.04 | 15 ms | 14 ms | 14 ms | 1 of 1 | 0 of 2 |
| Ubuntu 24.04 | 19 ms | 18 ms | 18 ms | 1 of 1 | 0 of 2 |

These are six quick audits of two small fixtures. Setup and the fixture mode change took less than one millisecond each at the timer precision. The measurements cover CLI execution and one seeded permission check. A customer pilot needs separate numbers for rollout, reviewer-confirmed findings, and operator time to fix. [Workflow and job results](https://github.com/Ilia-Shakeri/LinSecGuard/actions/runs/48965601890)

## Reproduce

Run `python3 scripts/pilot.py` from the source checkout on a disposable Ubuntu host with systemd and iproute2. The script creates and removes its own fixture, checks the expected results, and prints one JSON record.

## Live pilot brief

Agree on one platform team, its inventory scope, which data may leave a host, and who reviews the findings. Compare the first two scheduled runs against the team's existing workflow. Record host counts, setup time, useful and incorrect findings, and time to fix. Ask the team to approve the exact figures and any company name before publishing a case study.
