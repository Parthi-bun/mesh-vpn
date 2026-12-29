#!/usr/bin/env bash
# Installs the coordination server on another computer, or updates it there. That computer needs
# Linux with systemd, and an SSH login as root or as a user that may use sudo without a password.
#
#   deploy/server.sh root@203.0.113.5 PUBLIC_KEY [NAME:PORT]
#
# PUBLIC_KEY is what "meshctl admin init" has printed. NAME:PORT is how the nodes reach the
# server. Without it, that is port 443 at the address that SSH uses. At the end, this prints the
# address for "meshctl admin connect".
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
	echo "usage: deploy/server.sh USER@COMPUTER PUBLIC_KEY [NAME:PORT]" >&2
	exit 2
fi
readonly login=$1 key=$2 host=${3:-${1##*@}:443}
cd "$(dirname "${BASH_SOURCE[0]}")/.."

case $(ssh "$login" uname -m) in
	x86_64) architecture=amd64 ;;
	aarch64) architecture=arm64 ;;
	*)
		echo "$login has an unknown kind of processor" >&2
		exit 1
		;;
esac

files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$architecture go build -trimpath -o "$files/" ./cmd/mesh-control ./cmd/meshd ./cmd/meshctl
cp deploy/install.sh deploy/*.service "$files/"
printf 'ADMIN=%s\nHOST=%s\n' "$key" "$host" >"$files/mesh-control.env"

# The files travel as the input of a single command, so one login is enough. The first two settings
# leave out the attributes that macOS gives to files, which mean nothing there.
COPYFILE_DISABLE=1 tar --no-xattrs -C "$files" -c . | ssh -C "$login" '
	files=$(mktemp -d) && trap "rm -rf $files" EXIT && tar -C "$files" -x && cd "$files" &&
	if [ "$(id -u)" = 0 ]; then sh install.sh; else sudo sh install.sh; fi'
