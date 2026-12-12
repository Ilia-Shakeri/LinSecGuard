# Portfolio upgrade plan

Each numbered step gets its own test, commit, push, and remote check. Keep host checks read-only. Keep changes under the existing explicit `manage --apply` command.

| Step | Upgrade | Proof |
| --- | --- | --- |
| 1 | Give the CLI a version and a portable smoke test. | Version and help work from a portable checkout, including with a missing config. |
| 2 | Build an optional Whiptail terminal dashboard. | Menu, check output, cancel, and missing dependency have tests. |
| 3 | Add quick and full audit profiles. | Tests verify check order, skipped checks, and exit status. |
| 4 | Add a stable JSON summary with data minimization. | A parser accepts the output and no raw host data enters it. |
| 5 | Compare two saved summaries offline. | Tests cover unchanged, changed, and invalid snapshots. |
| 6 | Add a read-only dependency doctor. | It identifies usable tools and optional features. |
| 7 | Add a single-filesystem scan option. | Fixture tests verify that it reaches the GNU find invocation. |
| 8 | Expand native CI to Fedora and run the real terminal dashboard. | Verify DNF and Whiptail on hosted Linux. |
| 9 | Build a reproducible, versioned download with SHA-256. | Two builds agree and a fresh extraction runs. |
| 10 | Gate tagged releases and review public content. | Verify release checks, a scrubbed source tree, and a public download. |

After the code steps, refresh the README with a capture of the actual program, review documents and tracked files for use and sensitivity, and publish the verified release.
