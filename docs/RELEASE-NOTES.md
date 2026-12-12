# LinSecGuard 1.0.0

- Launch straight into Whiptail with `./LinSecGuard.sh`. The text menu works without Whiptail, and the CLI still offers seven built-in checks.
- Run a quick or full audit. Save a JSON status summary without raw host output and compare two summaries offline.
- Run headless fleet checks from an existing scheduler or the Ansible example. Per-check time limits keep partial reports usable.
- Evaluate team policies with expiring exceptions. Track new, fixed, open, and unavailable findings. Export selected CSV fields and plan report expiry.
- Check dependencies and configuration with `doctor`. Keep file scans on one filesystem when needed.
- Run Lynis from the main dashboard or CLI. Import a saved report through the CLI to get a summary without its raw contents.
- Preview service, file permission, UFW, and update actions before applying them. Record explicit actions in an optional private change log.
- Download the archive, CycloneDX SBOM, and `SHA256SUMS` together. The release workflow verifies signed build provenance before publication.
- Hosted checks cover Ubuntu 22.04 and 24.04, Fedora 44 DNF5, real Whiptail key navigation, and a real Lynis audit.

See the [README](https://github.com/Ilia-Shakeri/LinSecGuard/blob/v1.0.0/README.md) for installation and the [operations guide](https://github.com/Ilia-Shakeri/LinSecGuard/blob/v1.0.0/docs/OPERATIONS.md) for change controls.

The [controlled pilot results](https://github.com/Ilia-Shakeri/LinSecGuard/blob/v1.0.0/docs/PILOT.md) cover reproducible test-host runs on both Ubuntu versions.
