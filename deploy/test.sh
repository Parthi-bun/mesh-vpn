#!/usr/bin/env bash
# Sets up a server on this computer with server.sh, and makes the computer a member of its mesh.
# It isn't cleaned up afterwards, so run this only on a computer that you can throw away.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
go build -o "$files/" ./cmd/meshctl
login=$(id -un)@localhost
readonly files login

fail() {
	echo "$1" >&2
	exit 1
}

# must_fail runs a command that isn't allowed to succeed.
must_fail() { if "$@"; then fail "this should have failed: $*"; fi; }

admin() { "$files/meshctl" admin "$1" -file "$files/admin.json" "${@:2}"; }

# On some of GitHub's computers, port 443 is taken. Like that one, this port needs a permission.
set_up() { deploy/server.sh "$@" "$login" "$key" 127.0.0.1:444; }

# connected waits until meshd has found the server and the relay.
connected() {
	local status
	for _ in {1..100}; do
		status=$(sudo meshctl status 2>&1) || true
		if grep -q '^Server:.* (connected)$' <<<"$status" && grep -q '^Relay: *connected$' <<<"$status"; then
			return
		fi
		sleep 0.1
	done
	echo "$status" >&2
	sudo journalctl --unit mesh-control --unit meshd --no-pager --lines 50 >&2
	fail "meshd isn't connected $1"
}

# run_of tells one run of a service from the next.
run_of() { systemctl show --property InvocationID --value "$1"; }

echo "== Setting up the server"
key=$(admin init | head -n 1)
address=$(set_up)
echo "$address"
admin connect "$address"

echo "== Joining the mesh, and having the service take over"
admin invite web | grep -o 'mesh://.*' | sudo meshctl up
sudo systemctl enable --quiet --now meshd
connected "after the start"

echo "== Refusing arguments that would stop the server"
run=$(run_of mesh-control)
must_fail deploy/server.sh "$login" "$key" https://127.0.0.1:444
must_fail deploy/server.sh "$login" "${key%=}" 127.0.0.1:444
[ "$(run_of mesh-control)" = "$run" ] || fail "the server was stopped"

echo "== Updating the server, which has to keep its key and its data"
run=$(run_of meshd)
[ "$(set_up)" = "$address" ] || fail "the server has another address now"
[ "$(run_of meshd)" != "$run" ] || fail "meshd still runs the old program"
connected "after the update"

echo "== Losing the server's data, and continuing with a copy"
copy=$files/copy.tar.gz
deploy/backup.sh "$login" "$copy"
[ "$(stat --format %a "$copy")" = 600 ] || fail "others can read the server's key"
checksum=$(sha256sum "$copy")
mkdir "$files/broken"
printf '#!/bin/sh\necho incomplete\nexit 255\n' >"$files/broken/ssh"
chmod +x "$files/broken/ssh"
must_fail env "PATH=$files/broken:$PATH" deploy/backup.sh "$login" "$copy"
[ "$(sha256sum "$copy")" = "$checksum" ] || fail "an incomplete copy has replaced a good one"
must_fail set_up -copy "$copy" # The server still has its data.
sudo systemctl stop mesh-control
sudo rm -r /var/lib/private/mesh-control
[ "$(set_up -copy "$copy")" = "$address" ] || fail "the server has another address now"
admin connect "$address"
connected "after that"

echo "== Killing both programs"
sudo pkill -KILL -x mesh-control
sudo pkill -KILL -x meshd
sleep 1
connected "after a crash"

echo "== Stopping the VPN, which has to stay off"
sudo meshctl down
sleep 3
if systemctl is-active --quiet meshd || sudo meshctl status 2>/dev/null; then
	fail "the VPN is on again"
fi
systemctl show --property LimitNOFILE --property MemoryMax mesh-control
systemd-analyze security --no-pager mesh-control | tail -n 1
