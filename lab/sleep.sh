#!/usr/bin/env bash
# Sends a virtual laptop to sleep while it writes to another member of its mesh, and measures how long
# it takes after waking up until the next line arrives. All other tests only simulate sleep.
#
# This computer runs the server and is the other member. It needs KVM, and downloads Ubuntu. It isn't
# cleaned up afterwards, so run this only on a computer that you can throw away.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

readonly image=https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
readonly limit=2000 # Milliseconds from waking up to the next line. Usually, it takes 250.

files=$(mktemp -d)
readonly files
trap 'jobs -p | xargs --no-run-if-empty kill' EXIT

fail() {
	echo "$1" >&2
	echo "== The laptop's log" >&2
	laptop sudo cat /var/lib/meshvpn/meshd.log >&2 || true
	echo "== This computer's log" >&2
	sudo cat /var/lib/meshvpn/meshd.log >&2 || true
	exit 1
}

# wait_for repeats a command until it succeeds.
wait_for() {
	local end=$((SECONDS + 120))
	until "$@"; do
		((SECONDS < end)) || fail "this has failed for two minutes: $*"
		sleep 0.1
	done
}

now() { echo "${EPOCHREALTIME/./}"; } # In microseconds.

admin() { "$files/meshctl" admin "$1" -file "$files/admin.json" "${@:2}"; }

readonly ssh_options=(-i "$files/key" -o ConnectTimeout=5 -o LogLevel=ERROR
	-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
laptop() { ssh -p 2222 "${ssh_options[@]}" ubuntu@localhost "$@"; }

# hardware gives an order to QEMU, which plays the laptop's hardware.
hardware() { socat - "UNIX-CONNECT:$files/monitor" <<<"$1"; }

is_running() { laptop true 2>/dev/null; }
is_asleep() { [[ $(hardware "info status") == *suspended* ]]; }

# sleep_for sends the laptop to sleep, and wakes it up after some seconds.
sleep_for() {
	local woken arrived delay
	laptop sudo systemd-run --quiet --on-active=1 systemctl suspend
	wait_for is_asleep
	sleep "$1"
	is_asleep || fail "the laptop has woken up by itself"
	woken=$(now)
	hardware system_wakeup >/dev/null
	sleep 10
	arrived=$(awk -v woken="$woken" '$1 > woken { print; exit }' "$files/arrivals")
	[ -n "$arrived" ] || fail "nothing has arrived since the laptop woke up"
	delay=$(((arrived - woken) / 1000))
	echo "After $1 seconds of sleep, it took $delay ms until the next line arrived."
	((delay <= limit)) || fail "this is more than $limit ms"
	(($(now) - $(tail -n 1 "$files/arrivals") < 1000000)) || fail "the connection is stuck again"
}

echo "== Starting the server, and joining its mesh"
CGO_ENABLED=0 go build -o "$files/" ./cmd/meshd ./cmd/meshctl ./cmd/mesh-control
key=$(admin init | head -n 1)
"$files/mesh-control" -admin "$key" -host "$(hostname -I | cut -d ' ' -f 1):4443" \
	-data "$files/server" 2>"$files/server.log" &
wait_for grep --quiet mesh:// "$files/server.log"
admin connect "$(grep -om 1 'mesh://[^ ]*' "$files/server.log")"
echo '{"rules": [{"from": ["laptop"], "to": ["web"], "allow": ["tcp:7000"]}]}' >"$files/policy.json"
admin policy "$files/policy.json"
admin invite web | grep -o 'mesh://.*' | sudo "$files/meshctl" up

echo "== Starting the laptop, which joins as well"
curl --fail --silent --show-error --location --retry 3 --output "$files/disk" "$image"
ssh-keygen -q -t ed25519 -N '' -f "$files/key"
printf '#cloud-config\nssh_authorized_keys: ["%s"]\n' "$(cat "$files/key.pub")" >"$files/user-data"
cloud-localds "$files/settings" "$files/user-data"
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -display none \
	-monitor "unix:$files/monitor,server=on,wait=off" \
	-nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 \
	-drive "file=$files/disk,if=virtio" -drive "file=$files/settings,if=virtio,format=raw" &
wait_for is_running
scp -q -P 2222 "${ssh_options[@]}" "$files/meshd" "$files/meshctl" ubuntu@localhost:
admin invite laptop | grep -o 'mesh://.*' | laptop sudo ./meshctl up

echo "== Writing to this computer, 20 lines per second"
socat -u TCP-LISTEN:7000 - | while read -r; do now; done >"$files/arrivals" &
wait_for laptop getent hosts web.mesh.internal
laptop "nohup bash -c 'while sleep 0.05; do echo; done >/dev/tcp/web.mesh.internal/7000' >/dev/null 2>&1 &"
wait_for test -s "$files/arrivals"

sleep_for 20
sleep_for 200 # This is longer than a session lives.
laptop sudo grep slept= /var/lib/meshvpn/meshd.log
