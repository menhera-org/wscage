#!/bin/sh
# usage: make-source.sh OUTPUT-DIRECTORY
# Builds the unsigned Debian source package from the committed tree. Needs git, cargo and dpkg-dev.
set -eu

out=$1
cd "$(git rev-parse --show-toplevel)"
name=wscage-$(dpkg-parsechangelog -S Version)
git rev-parse --quiet --verify HEAD > /dev/null || {
    echo 'commit the release first: only committed files are packaged' >&2
    exit 1
}
[ -z "$(git status --porcelain)" ] || echo 'warning: uncommitted changes are not packaged' >&2

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$tmp/$name"
git archive HEAD | tar -xf - -C "$tmp/$name"

# DECISION(2026-12-29): the source package contains all crates. Why: package builds are offline, and
#   the suite lacks some of the crates, such as ml-kem and ml-dsa. Rejected: librust-*-dev build
#   dependencies (incomplete).
(
    cd "$tmp/$name"
    cargo vendor --locked --versioned-dirs vendor > /dev/null
    # The export is clean already, and cleaning would require the build dependencies here.
    dpkg-buildpackage -S -us -uc -nc -d
)

# A native package is exactly these files.
stem=$(echo "$name" | tr - _)
(
    cd "$tmp"
    for f in "$stem.dsc" "$stem.tar.xz" "${stem}_source.buildinfo" "${stem}_source.changes"; do
        [ -f "$f" ] || { echo "$f is missing" >&2; exit 1; }
    done
    [ "$(find . ! -name . -prune -type f | wc -l)" -eq 4 ] || { echo 'unexpected artifacts' >&2; exit 1; }
    for list in "$stem.dsc" "${stem}_source.changes"; do
        sed -n '/^Checksums-Sha256:/,/^[^ ]/s/^ \([0-9a-f]\{64\}\) [0-9]* \(.*\)/\1  \2/p' "$list" > sums
        [ -s sums ] && sha256sum -c sums
    done
    rm sums
)
mkdir -p "$out"
mv "$tmp/$stem"* "$out/"
