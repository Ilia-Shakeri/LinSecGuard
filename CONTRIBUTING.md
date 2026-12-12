# Contributing

Run the syntax check, lint, and fixtures from the repository root on Linux. The fixtures need Bash, GNU tools, and Python 3.

```bash
for script in LinSecGuard.sh lib/admin.sh tests/checks.sh; do
  bash -n "$script" || exit
done
shellcheck --external-sources --check-sourced LinSecGuard.sh tests/checks.sh
bash tests/checks.sh
bash tests/lynis.sh
python3 -B tests/enterprise.py
```

Fixture tests use temporary files and fake host commands. The GitHub workflow separately tests services, sockets, SSH configuration, and UFW on disposable Ubuntu runners, drives real Whiptail in a pseudoterminal, and runs the DNF5 check in Fedora 44. Run privileged changes only on a test host you can recover.

When reporting a problem, include the LinSecGuard revision, distro, shell version, command, and exit status. Redact host names, user names, addresses, tokens, and log entries that identify people or machines.

When changing a command, update its help and examples in the same commit. Add a fixture for new failure modes and include native evidence for changed host behavior when possible.

Run `bash tests/package.sh` to build two archives and SBOMs from the same Git commit, compare the bytes, and check a fresh extraction. Use `bash scripts/build-release.sh HEAD` to write the archive, SBOM, and checksum to `dist/`.

For a release, update `VERSION` and the [release notes](docs/RELEASE-NOTES.md), verify the branch checks, then push a matching annotated tag. The tag workflow runs the test suite and a redacted secret scan before it publishes the package and checksum.
