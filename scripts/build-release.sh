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
if python3 -c 'import sys; sys.exit(sys.version_info.major != 3)' >/dev/null 2>&1; then
    python=python3
elif python -c 'import sys; sys.exit(sys.version_info.major != 3)' >/dev/null 2>&1; then
    python=python
else
    printf 'Python 3 is required to build the SBOM.\n' >&2
    exit 2
fi
mkdir -p -- "$output"
output=$(CDPATH='' cd -- "$output" && pwd -P)
stage=$(mktemp -d "$output/.build.XXXXXX")
trap 'rm -f -- "$stage/$archive" "$stage/SHA256SUMS" "$stage/sbom.cdx.json"; rmdir -- "$stage"' EXIT

git -C "$repo" archive --format=tar --prefix="$name/" "$commit" -- \
    LinSecGuard.sh LinSecGuard.conf VERSION LICENSE README.md ROADMAP.md CONTRIBUTING.md lib docs assets |
    gzip -n > "$stage/$archive"
(
    cd -- "$stage"
    "$python" "$repo/scripts/sbom.py" "$archive" "$version" "$commit" > sbom.cdx.json
    sha256sum -- "$archive" sbom.cdx.json > SHA256SUMS
)
mv -- "$stage/$archive" "$stage/sbom.cdx.json" "$stage/SHA256SUMS" "$output"
printf 'Built %s, SBOM, and SHA256SUMS from %s.\n' "$archive" "$commit"
