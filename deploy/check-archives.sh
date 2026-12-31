#!/usr/bin/env bash
# Checks the archives of a release. They have to contain the licences of everything that is in their
# programs, and the programs must not depend on the settings of whoever builds them.
#
#   deploy/check-archives.sh DIRECTORY
set -euo pipefail

if [ $# -ne 1 ]; then
	echo "usage: deploy/check-archives.sh DIRECTORY" >&2
	exit 2
fi
readonly archives=$1
deploy=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
readonly deploy files

fail() {
	echo "$1" >&2
	exit 1
}

# libraries_in prints the name and the directory of each library in some programs. Go's own is one of them.
libraries_in() {
	echo "go $(go -C "$deploy" env GOROOT)"
	go version -m "$@" | awk '$1 == "dep" { print $2 }' | sort -u | xargs go -C "$deploy" list -m -f '{{.Path}} {{.Dir}}'
}

for archive in "$archives"/*.tar.gz; do
	name=$(basename "$archive" .tar.gz)
	mkdir "$files/$name"
	tar -C "$files/$name" -xzf "$archive"
	licences=$(<"$files/$name/mesh-vpn/LICENSES.txt")
	libraries=$(libraries_in "$files/$name"/mesh-vpn/{meshctl,meshd,mesh-control,natprobe})
	while read -r library directory; do
		for licence in "$directory"/LICENSE*; do
			section="=== $library: $(basename "$licence") ==="$'\n\n'$(<"$licence")
			[[ $licences == *"$section"* ]] || fail "$name lacks the $(basename "$licence") of $library"
		done
	done <<<"$libraries"
	echo "$name has the licences of $(wc -l <<<"$libraries" | tr -d ' ') libraries"
done

mkdir "$files/again"
GOFLAGS='-tags=other -ldflags=-w' GOAMD64=v3 GOEXPERIMENT=nogreenteagc "$deploy/package.sh" linux amd64 "$files/again.tar.gz"
tar -C "$files/again" -xzf "$files/again.tar.gz"
diff -r "$files/mesh-vpn-linux-amd64" "$files/again" || fail "the settings of the caller change the programs"
