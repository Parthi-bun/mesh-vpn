#!/usr/bin/env bash
# Saves the key and the database of a coordination server in a file on this computer. The server
# stops for a moment. Only those who are logged in as you can read the file, because whoever has
# the key can pretend to be the server.
#
#   deploy/backup.sh root@203.0.113.5 mesh-control.tar.gz
set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: deploy/backup.sh USER@COMPUTER FILE" >&2
	exit 2
fi
readonly login=$1 file=$2

# An older copy stays until the new one is complete.
umask 077
trap 'rm -f "$file.new"' EXIT
ssh "$login" '
	save="systemctl stop mesh-control; tar -C /var/lib/private -cz mesh-control; result=\$?; systemctl start mesh-control; exit \$result"
	if [ "$(id -u)" = 0 ]; then sh -c "$save"; else sudo sh -c "$save"; fi' >"$file.new"
mv "$file.new" "$file"
