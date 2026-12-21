#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(tr -d '[:space:]' < "$REPO_ROOT/VERSION")"
ARCH="${1:-$(dpkg --print-architecture)}"

cd "$REPO_ROOT"
rm -rf debian
cp -r packaging/debian debian

# Sync changelog version with root VERSION
if ! head -n1 debian/changelog | grep -q "($VERSION-1)"; then
    dch -v "${VERSION}-1" --distribution unstable "Release ${VERSION}" 2>/dev/null || \
            sed -i "1s/([^)]*)/(${VERSION}-1)/" debian/changelog
fi

dpkg-buildpackage -us -uc -b -a"$ARCH"
rm -rf debian
echo "Built Debian packages for version $VERSION ($ARCH) in parent directory."
