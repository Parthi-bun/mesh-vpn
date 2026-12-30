#!/usr/bin/env bash
# Builds the programs for one kind of computer, and packs them into an archive together with the
# script that installs them.
#
#   deploy/package.sh linux|macos amd64|arm64 FILE
set -euo pipefail

if [ $# -ne 3 ]; then
	echo "usage: deploy/package.sh linux|macos amd64|arm64 FILE" >&2
	exit 2
fi
readonly system=$1 processor=$2 archive=$3
source=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
toolchain=$(sed -n 's/^toolchain //p' "$source/go.mod")
files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
readonly source toolchain files

# With these settings, everybody gets the same programs from the same commit. If another version of Go
# is installed, it fetches the right one.
export GOTOOLCHAIN=$toolchain CGO_ENABLED=0 GOOS=${system/macos/darwin} GOARCH=$processor
readonly programs=(./cmd/meshctl ./cmd/meshd ./cmd/mesh-control ./cmd/natprobe)
go build -C "$source" -trimpath -o "$files/mesh-vpn/" "${programs[@]}"
cp "$source/deploy/install.sh" "$files/mesh-vpn/"
if [ "$system" = linux ]; then
	cp "$source"/deploy/*.service "$source/deploy/meshd.rules" "$files/mesh-vpn/"
fi
# Whoever passes these programs on also has to pass on the licences of the libraries in them.
libraries=$(go list -C "$source" -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' "${programs[@]}" | sort -u)
while read -r library directory; do
	for file in "$directory"/LICENSE*; do
		printf '=== %s: %s ===\n\n' "$library" "$(basename "$file")"
		cat "$file"
		echo
	done
done >"$files/mesh-vpn/LICENSES.txt" <<<"go $(go env GOROOT)
$libraries"
# These two settings leave out the attributes that macOS gives to files, which mean nothing elsewhere.
COPYFILE_DISABLE=1 tar --no-xattrs -C "$files" -czf "$archive" mesh-vpn
