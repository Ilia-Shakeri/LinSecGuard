#!/usr/bin/env bash
set -euo pipefail

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
temp_root=$(CDPATH='' cd -- "${TMPDIR:-/tmp}" && pwd -P)
work=$(mktemp -d "$temp_root/linsecguard-package.XXXXXX")
[[ $work == "$temp_root"/linsecguard-package.* && ! -L $work ]]
trap 'rm -rf -- "$work"' EXIT
ref=${1:-HEAD}
version=$(git -C "$repo" show "$ref:VERSION")
name=linsecguard-$version
archive=$name.tar.gz

bash "$repo/scripts/build-release.sh" "$ref" "$work/first"
bash "$repo/scripts/build-release.sh" "$ref" "$work/second"
cmp "$work/first/$archive" "$work/second/$archive"
cmp "$work/first/SHA256SUMS" "$work/second/SHA256SUMS"
cmp "$work/first/sbom.cdx.json" "$work/second/sbom.cdx.json"
printf 'SSH_PORT=2222\n' > "$work/shared.conf"
cp -- "$work/shared.conf" "$work/original.conf"
(
    cd -- "$work/first"
    sha256sum -c SHA256SUMS
    tar -xzf "$archive"
    cd -- "$name"
    [[ ! -e .git && ! -e .github && ! -e tests ]]
    [[ $(bash LinSecGuard.sh --version) == "LinSecGuard $version" ]]
    bash LinSecGuard.sh --help > /dev/null
    bash LinSecGuard.sh --config "$work/shared.conf" menu </dev/null >/dev/null
)
(
    cd -- "$work/second"
    tar -xzf "$archive"
    bash "$name/LinSecGuard.sh" --config "$work/shared.conf" menu </dev/null >/dev/null
)
cmp "$work/shared.conf" "$work/original.conf"
printf 'Release bundle is reproducible and launches.\n'
