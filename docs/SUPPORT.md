# Supported environments

The [CI workflow](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml?query=branch%3Amain) records the tool versions installed for each run. Use the job for the exact revision when comparing results.

| Environment | Native proof |
| --- | --- |
| Ubuntu 22.04 | OpenSSH defaults, UFW status and sampled rule changes, systemd, sockets, permissions, auth summary, APT, and the controlled pilot |
| Ubuntu 24.04 | Same host checks as 22.04, plus the localhost Ansible example, real Whiptail navigation, and a real optional Lynis audit |
| Fedora 44 container | CLI smoke and cached DNF5 check |

Bash 4+ and GNU userland are the declared runtime. CI uses the Bash packages shipped by the environments above. Older Bash, YUM, firewalld, nftables, and iptables lack native coverage in this matrix. Their availability on a host does not prove that the local check can access useful data.

Fleet automation should start as a regular user. Reading SSH defaults, firewall rules, some journal data, and process ownership may require more permissions. The reports can show an incomplete check. Host updates and privileged changes use the separate `manage` path. See [operations](OPERATIONS.md).

## Release verification and offline upgrade

The archive, SHA-256 manifest, and CycloneDX file manifest can be built and checked locally. The SBOM lists files shipped in the archive. Host packages such as Bash and Whiptail come from your distro.

The tagged release job signs build provenance and checks the archive signature before uploading it. After publication, run `gh attestation verify linsecguard-1.0.0.tar.gz --repo Ilia-Shakeri/LinSecGuard` on a connected verification host. Transfer the verified archive and checksum to an offline system and run `sha256sum -c SHA256SUMS` before extraction. [GitHub artifact attestation guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

For upgrades, keep site settings in a file outside the package directories and use `--config FILE`. Extract each release next to the current one and run help, version, and a read-only check. Change the scheduler path once the new copy works. To roll back, restore the previous path.
