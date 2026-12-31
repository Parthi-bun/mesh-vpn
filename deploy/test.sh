#!/usr/bin/env bash
# Sets up a server on this computer with server.sh, and makes the computer a member of its mesh. A
# network namespace plays another one. Nothing is removed afterwards, so run this only on a computer
# that you can throw away.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

start=$(date '+%F %T')
files=$(mktemp -d)
trap 'sudo rm -rf "$files"' EXIT # Some of the files belong to root.
go build -o "$files/" ./cmd/meshctl
login=$(id -un)@localhost
readonly start files login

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

# check_new_run makes sure that a service runs, and that this isn't the run from before.
check_new_run() {
	local run
	run=$(run_of "$1")
	if ! systemctl is-active --quiet "$1" || [ -z "$run" ] || [ "$run" = "$2" ]; then fail "$1 hasn't started again"; fi
}

# check_rights makes sure that a service runs as its own user, and has a single right of root.
check_rights() {
	local service=$1 right=$2 process user set
	process=$(systemctl show --property MainPID --value "$service")
	user=$(ps -o user= -p "$process")
	[ "$user" = "$service" ] || fail "$service runs as $user $3"
	for set in Prm Eff Bnd Amb; do
		grep -Eq "^Cap$set:[[:space:]]+0*$right\$" "/proc/$process/status" ||
			fail "$service has other rights than expected $3: $(grep "^Cap$set" "/proc/$process/status")"
	done
}
readonly network_settings=1000 low_ports=400 # CAP_NET_ADMIN is bit 12, and CAP_NET_BIND_SERVICE is bit 10.

# check_member does the same for meshd, whose files used to belong to root.
check_member() {
	local strange
	check_rights meshd $network_settings "$1"
	strange=$(sudo find /var/lib/meshvpn ! -user meshd)
	[ -z "$strange" ] || fail "some of meshd's files belong to somebody else $1: $strange"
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
check_rights mesh-control $low_ports "after the start"

echo "== Not joining the mesh, because there is no server at the other port"
invite=$(admin invite web | grep -o 'mesh://.*')
must_fail sudo meshctl up <<<"${invite/:444/:445}"
must_fail sudo systemctl start meshd
[ "$(systemctl is-active meshd)" = failed ] || fail "meshd tries again and again, although it isn't a member of a mesh"

echo "== Joining the mesh, and having the service take over"
sudo meshctl up <<<"$invite"
sudo systemctl enable --quiet --now meshd
connected "after the start"
check_member "after the start"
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
server=$(run_of mesh-control)
must_fail deploy/server.sh "$login" "$key" "https://$host"
must_fail deploy/server.sh "$login" "$key" "${host%:*}:65536"
must_fail deploy/server.sh "$login" "${key%=}" $host
[ "$(run_of mesh-control)" = "$server" ] || fail "the server was stopped"

echo "== Updating the server, which has to keep its key, its data and its options"
echo 'OPTIONS="-metrics 127.0.0.1:9587"' | sudo tee -a /etc/default/mesh-control
echo 'OPTIONS="-metrics 127.0.0.1:9586"' | sudo tee /etc/default/meshd
member=$(run_of meshd)
same=$(set_up)
[ "$same" = "$address" ] || fail "the server has another address now: $same"
check_new_run mesh-control "$server"
check_new_run meshd "$member"
connected "after the update"
curl -sS http://127.0.0.1:9587/metrics | grep '^mesh_control_nodes_online 1$'
curl -sS http://127.0.0.1:9586/metrics | grep '^meshvpn_server_connected 1$'

echo "== Updating both programs from an archive"
deploy/package.sh linux "$(go env GOARCH)" "$files/programs.tar.gz"
tar -C "$files" -xzf "$files/programs.tar.gz"
server=$(run_of mesh-control) member=$(run_of meshd)
sudo "$files/mesh-vpn/install.sh"
check_new_run mesh-control "$server"
check_new_run meshd "$member"
connected "after the update from an archive"

echo "== Updating with a full disk, which must not damage the installed programs"
readonly programs=(meshctl meshd mesh-control natprobe)
size=$(cd "$files/mesh-vpn" && du --total --block-size=1K "${programs[@]}" | awk 'END { print $1 }')
sudo mount -t tmpfs -o "size=$((size / 2))k" tmpfs /usr/local/bin
for program in "${programs[@]}"; do echo old | sudo tee "/usr/local/bin/$program" >/dev/null; done
must_fail sudo "$files/mesh-vpn/install.sh"
for program in "${programs[@]}"; do
	grep -qx old "/usr/local/bin/$program" || fail "$program is damaged"
done
sudo umount /usr/local/bin

echo "== Updating while something keeps the services from starting, which must not go unnoticed"
for service in meshd mesh-control; do
	sudo cp /etc/default/$service "$files/options"
	echo 'OPTIONS="-unknown"' | sudo tee -a /etc/default/$service
	must_fail sudo "$files/mesh-vpn/install.sh"
	sudo cp "$files/options" /etc/default/$service
	sudo systemctl restart $service
done
connected "after an update that failed"

echo "== Losing the server's data, and continuing with a copy"
copy=$files/copy.tar.gz
deploy/backup.sh "$login" "$copy"
[ "$(stat --format %a "$copy")" = 600 ] || fail "others can read the server's key"
systemctl is-active --quiet mesh-control || fail "the server is off after the backup"
checksum=$(sha256sum "$copy")
# These play a connection that breaks, and one that delivers something else.
mkdir "$files/broken" "$files/silent"
printf '#!/bin/sh\necho incomplete\nexit 255\n' >"$files/broken/ssh"
printf '#!/bin/sh\n' >"$files/silent/ssh"
chmod +x "$files"/{broken,silent}/ssh
for ssh in broken silent; do
	must_fail env "PATH=$files/$ssh:$PATH" deploy/backup.sh "$login" "$copy"
	[ "$(sha256sum "$copy")" = "$checksum" ] || fail "an incomplete copy has replaced a good one"
done
must_fail set_up -copy "$copy" # The server still has its data.
sudo systemctl stop mesh-control
sudo rm -r /var/lib/private/mesh-control
head -c 1000 "$copy" >"$files/part.tar.gz"
mkdir "$files/mesh-control"
tar -C "$files" -czf "$files/empty.tar.gz" mesh-control
must_fail set_up -copy "$files/part.tar.gz"
must_fail set_up -copy "$files/empty.tar.gz"
same=$(set_up -copy "$copy")
[ "$same" = "$address" ] || fail "the server has another address now: $same"
admin connect "$address"
connected "after that"

echo "== Saving a copy of a server that doesn't start again, which must not go unnoticed"
echo 'OPTIONS="-unknown"' | sudo tee -a /etc/default/mesh-control
must_fail deploy/backup.sh "$login" "$files/last.tar.gz"
tar -tzf "$files/last.tar.gz" mesh-control/server.key mesh-control/mesh.db
sudo sed -i '$d' /etc/default/mesh-control
sudo systemctl restart mesh-control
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
check_member "after another takeover"

echo "== Joining again after a revocation, with the same name"
admin revoke web
invite=$(admin invite web | grep -o 'mesh://.*')
sudo meshctl down
sudo rm -r /var/lib/meshvpn
sudo meshctl up <<<"$invite"
sudo systemctl start meshd
connected "after joining again"
check_member "after joining again"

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

echo "== Looking for complaints of systemd"
if sudo journalctl --unit mesh-control --unit meshd --since "$start" --no-pager | grep "systemd\[1\].*notification"; then
	fail "systemd hears from another program than the service"
fi

systemctl show --property LimitNOFILE --property MemoryMax mesh-control
for service in mesh-control meshd; do
	systemd-analyze security --no-pager $service | tail -n 1
done
