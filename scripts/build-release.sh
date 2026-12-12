#!/usr/bin/env bash
set -euo pipefail

if (( $# > 2 )); then
    printf 'Usage: %s [GIT_REF] [OUTPUT_DIR]\n' "$0" >&2
    exit 2
fi

repo=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
ref=${1:-HEAD}
output=${2:-"$repo/dist"}
commit=$(git -C "$repo" rev-parse --verify --end-of-options "$ref^{commit}")
version=$(git -C "$repo" show "$commit:VERSION")
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'VERSION must contain a numeric major.minor.patch version.\n' >&2
    exit 2
fi

name=linsecguard-$version
archive=$name.tar.gz
mkdir -p -- "$output"
output=$(CDPATH='' cd -- "$output" && pwd -P)
stage=$(mktemp -d "$output/.build.XXXXXX")
trap 'rm -f -- "$stage/$archive" "$stage/SHA256SUMS"; rmdir -- "$stage"' EXIT

git -C "$repo" archive --format=tar --prefix="$name/" "$commit" -- \
    LinSecGuard.sh LinSecGuard.conf VERSION LICENSE README.md ROADMAP.md CONTRIBUTING.md lib docs assets |
    gzip -n > "$stage/$archive"
(
    cd -- "$stage"
    sha256sum -- "$archive" > SHA256SUMS
)
mv -- "$stage/$archive" "$stage/SHA256SUMS" "$output"
printf 'Built %s and SHA256SUMS from %s.\n' "$archive" "$commit"
