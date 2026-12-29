#!/usr/bin/env bash
# Sets up a server on this computer with server.sh, and makes the computer a member of its mesh.
# It isn't cleaned up afterwards, so run this only on a computer that you can throw away.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
go build -o "$files/" ./cmd/meshctl

admin() { "$files/meshctl" admin "$1" -file "$files/admin.json" "${@:2}"; }

# On some of GitHub's computers, port 443 is taken. Like that one, this port needs a permission.
set_up() { deploy/server.sh "$(id -un)@localhost" "$key" 127.0.0.1:444; }

# connected waits until meshd has found the server and the relay.
connected() {
	for _ in {1..100}; do
		if sudo meshctl status 2>/dev/null | grep -cE '^(Server|Relay):.*connected' | grep -qx 2 &&
			! sudo meshctl status | grep -q 'not connected'; then
			return
		fi
		sleep 0.1
	done
	echo "meshd isn't connected $1:" >&2
	sudo meshctl status >&2 || true
	sudo journalctl --unit mesh-control --unit meshd --no-pager --lines 50 >&2
	return 1
}

echo "== Setting up the server"
key=$(admin init | head -n 1)
address=$(set_up)
echo "$address"
admin connect "$address"

echo "== Joining the mesh"
admin invite web | grep -o 'mesh://.*' | sudo meshctl up
sudo meshctl down
sudo systemctl enable --quiet --now meshd
connected "after the start"

echo "== Updating the server, which has to keep its key and its data"
if [ "$(set_up)" != "$address" ]; then
	echo "the server has another address now" >&2
	exit 1
fi
connected "after the update"

echo "== Replacing the server's data with a copy"
sudo sh -c 'systemctl stop mesh-control; tar -C /var/lib/private -cz mesh-control; systemctl start mesh-control' >"$files/copy.tar.gz"
sudo sh -c 'systemctl stop mesh-control; cd /var/lib/private && rm -rf mesh-control && tar -xz; systemctl start mesh-control' <"$files/copy.tar.gz"
connected "after that"

echo "== Killing both programs"
sudo pkill -KILL -x mesh-control
sudo pkill -KILL -x meshd
sleep 1
connected "after a crash"

echo "== Stopping the VPN, which has to stay off"
sudo meshctl down
sleep 3
if systemctl is-active --quiet meshd; then
	echo "meshd runs again" >&2
	exit 1
fi
systemd-analyze security --no-pager mesh-control | tail -n 1
