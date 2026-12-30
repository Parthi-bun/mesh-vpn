#!/usr/bin/env bash
# Sets up a server on this computer with server.sh, and makes the computer a member of its mesh. A
# network namespace plays another one. Nothing is removed afterwards, so run this only on a computer
# that you can throw away.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

files=$(mktemp -d)
trap 'sudo rm -rf "$files"' EXIT # Some of the files belong to root.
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
readonly host=10.77.0.1:444
set_up() { deploy/server.sh "$@" "$login" "$key" $host; }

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

# check_rights makes sure that meshd isn't root, and that it can only change the settings of the network.
check_rights() {
	local process set
	process=$(systemctl show --property MainPID --value meshd)
	[ "$(ps -o user= -p "$process")" = meshd ] || fail "meshd doesn't run as its own user $1"
	for set in Prm Eff Bnd Amb; do
		# CAP_NET_ADMIN is bit 12.
		grep -Eq "^Cap$set:[[:space:]]+0*1000\$" "/proc/$process/status" ||
			fail "meshd has other rights than expected $1: $(grep "^Cap$set" "/proc/$process/status")"
	done
	[ -z "$(sudo find /var/lib/meshvpn ! -user meshd)" ] || fail "some of meshd's files belong to somebody else $1"
}

echo "== Connecting this computer with another one"
sudo ip netns add elsewhere
sudo ip link add to-elsewhere type veth peer name eth0 netns elsewhere
sudo ip address add "${host%:*}/24" dev to-elsewhere
sudo ip link set to-elsewhere up
sudo ip -n elsewhere address add 10.77.0.2/24 dev eth0
sudo ip -n elsewhere link set eth0 up
sudo ip -n elsewhere link set lo up
elsewhere() { sudo ip netns exec elsewhere "$@"; }

echo "== Setting up the server"
key=$(admin init | head -n 1)
address=$(set_up)
echo "$address"
admin connect "$address"

echo "== Joining the mesh, and having the service take over"
admin invite web | grep -o 'mesh://.*' | sudo meshctl up
sudo systemctl enable --quiet --now meshd
connected "after the start"
check_rights "after the start"
[ "$(sudo stat --format %a /var/lib/meshvpn)" = 700 ] || fail "others can look into meshd's directory"
[ "$(getent hosts web | cut -d ' ' -f 1)" = 10.90.0.1 ] || fail "names don't work"
sudo nft list tables | grep -q meshvpn || fail "the address isn't protected"

echo "== Exchanging data with another member, whose name leads to it"
echo '{"rules": [{"from": ["*"], "to": ["*"], "allow": ["icmp", "tcp:8000"]}]}' >"$files/policy.json"
admin policy "$files/policy.json"
admin invite laptop | grep -o 'mesh://.*' | elsewhere meshctl up -state "$files/laptop"
sudo meshctl ping laptop
elsewhere meshctl ping -state "$files/laptop" web
elsewhere python3 -m http.server --bind 10.90.0.2 --directory "$files" 8000 >/dev/null 2>&1 &
for _ in {1..50}; do
	if elsewhere curl -so /dev/null http://10.90.0.2:8000/; then break; fi
	sleep 0.1
done
curl -sS --max-time 20 http://laptop.mesh.internal:8000/meshctl | cmp - "$files/meshctl"
elsewhere pkill -f "http.server --bind 10.90.0.2"
elsewhere meshctl down -state "$files/laptop"

echo "== Refusing arguments that would stop the server"
run=$(run_of mesh-control)
must_fail deploy/server.sh "$login" "$key" "https://$host"
must_fail deploy/server.sh "$login" "${key%=}" $host
[ "$(run_of mesh-control)" = "$run" ] || fail "the server was stopped"

echo "== Updating the server, which has to keep its key and its data"
run=$(run_of meshd)
[ "$(set_up)" = "$address" ] || fail "the server has another address now"
[ "$(run_of meshd)" != "$run" ] || fail "meshd still runs the old program"
connected "after the update"

echo "== Updating both programs from an archive"
deploy/package.sh linux "$(go env GOARCH)" "$files/programs.tar.gz"
tar -C "$files" -xzf "$files/programs.tar.gz"
libraries=$(go version -m "$files"/mesh-vpn/{meshctl,meshd,mesh-control} | awk '$1 == "dep" { print $2 }')
for library in $libraries; do
	grep -qF "=== $library: LICENSE" "$files/mesh-vpn/LICENSES.txt" || fail "the licence of $library is missing"
done
server=$(run_of mesh-control) member=$(run_of meshd)
sudo "$files/mesh-vpn/install.sh"
[ "$(run_of mesh-control)" != "$server" ] || fail "mesh-control still runs the old program"
[ "$(run_of meshd)" != "$member" ] || fail "meshd still runs the old program"
connected "after the update from an archive"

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

echo "== Starting it as root again, and going back to the service"
sudo meshctl up
connected "as root"
sudo systemctl start meshd
connected "after another takeover"
check_rights "after another takeover"

echo "== Root must not follow links that the service has left behind"
sudo systemctl stop meshd
for file in lock meshd.log; do
	sudo ln -sf "$files/planted" "/var/lib/meshvpn/$file"
	must_fail sudo meshctl up
	if sudo test -e "$files/planted"; then fail "root has followed the link in the place of $file"; fi
	sudo rm "/var/lib/meshvpn/$file"
done
sudo systemctl start meshd
connected "after that"

systemctl show --property LimitNOFILE --property MemoryMax mesh-control
for service in mesh-control meshd; do
	systemd-analyze security --no-pager $service | tail -n 1
done
