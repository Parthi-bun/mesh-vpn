#!/usr/bin/env bash
# Installs the coordination server on another computer, or updates it there. That computer needs
# Linux with systemd, and an SSH login as root or as a user that may use sudo without a password.
#
#   deploy/server.sh [-copy FILE] root@203.0.113.5 PUBLIC_KEY [NAME[:PORT]]
#
# PUBLIC_KEY is what "meshctl admin init" has printed. NAME:PORT is how the nodes reach the
# server. Without a name, that is the address that SSH uses, and the usual port is 443. At the end,
# this prints the address for "meshctl admin connect".
#
# With -copy, the server continues with what deploy/backup.sh has saved from another one.
set -euo pipefail

fail() {
	echo "$1" >&2
	exit 2
}

copy=
if [ "${1:-}" = -copy ] && [ $# -gt 1 ]; then
	copy=$2
	shift 2
	[ -r "$copy" ] || fail "can't read $copy"
	copy=$(cd "$(dirname "$copy")" && pwd)/$(basename "$copy")
fi
if [ $# -lt 2 ] || [ $# -gt 3 ]; then
	fail "usage: deploy/server.sh [-copy FILE] USER@COMPUTER PUBLIC_KEY [NAME[:PORT]]"
fi
readonly login=$1 key=$2 copy
host=${3:-$(ssh -T -G "$login" | awk '$1 == "hostname" { print $2 }')}
# These become part of a command on the other computer. install.sh looks at them more closely.
[[ $key$host =~ ^[A-Za-z0-9+/=:.-]+$ ]] || fail "$key or $host contains something unexpected"

processor=$(ssh "$login" uname -m)
case $processor in
	x86_64) architecture=amd64 ;;
	aarch64) architecture=arm64 ;;
	*) fail "$login has an unknown kind of processor: $processor" ;;
esac

files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
"$(dirname "${BASH_SOURCE[0]}")/package.sh" linux "$architecture" "$files/programs.tar.gz"
if [ -n "$copy" ]; then
	cp "$copy" "$files/copy.tar.gz"
fi

# The files travel as the input of a single command, so one login is enough. The key and the name are
# filled in here, and everything with a backslash there.
# shellcheck disable=SC2029
COPYFILE_DISABLE=1 tar --no-xattrs -C "$files" -c . | ssh "$login" "
	files=\$(mktemp -d) && trap 'rm -rf \"\$files\"' EXIT && cd \"\$files\" && tar -x && tar -xzf programs.tar.gz &&
	if [ -e copy.tar.gz ]; then mv copy.tar.gz mesh-vpn/; fi &&
	if [ \"\$(id -u)\" = 0 ]; then mesh-vpn/install.sh $key $host; else sudo mesh-vpn/install.sh $key $host; fi"
