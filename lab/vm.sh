#!/usr/bin/env bash
# Manages the Linux VM used for development on macOS.
#
#   lab/vm.sh up            create the VM if needed and start it
#   lab/vm.sh run CMD...    run a command as root in the repository, inside the VM
#   lab/vm.sh down          stop the VM
set -euo pipefail

readonly vm=meshvpn
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readonly repo

up() {
	if ! limactl list --quiet | grep -qx "$vm"; then
		limactl create --tty=false --name "$vm" --mount-only "$repo:w" "$repo/lab/lima.yaml"
	fi
	limactl start "$vm"
}

run() {
	# GOCACHE and GOMODCACHE live in the VM so root never writes to the host's caches.
	limactl shell --workdir "$repo" "$vm" sudo \
		env GOCACHE=/var/cache/go-build GOMODCACHE=/var/cache/go-mod GOFLAGS=-buildvcs=false "$@"
}

case "${1:-}" in
up) up ;;
run)
	shift
	run "$@"
	;;
down) limactl stop "$vm" ;;
*)
	sed -n '2,7s/^# \{0,1\}//p' "${BASH_SOURCE[0]}" >&2
	exit 2
	;;
esac
