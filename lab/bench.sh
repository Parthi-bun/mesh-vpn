#!/usr/bin/env bash
# Measures how fast this VPN is, next to the one in the Linux kernel and wireguard-go. That takes about
# six minutes. docs/performance.md explains the results.
#
#   lab/bench.sh [OPTIONS]                            between two namespaces, as root on Linux
#   lab/bench.sh [OPTIONS] root@CLIENT root@SERVER    between two other computers with Linux
#   COMMITS="A B" lab/bench.sh [OPTIONS]              compares versions of this VPN with each other
#
# The options are -rounds N, -time DURATION, and -profile, which also shows what the CPUs spend their
# time on. The computers need iperf3, ethtool, nft and wg, and perf for the profile.
#
# On macOS: lab/vm.sh run lab/bench.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

files=$(mktemp -d)
trap 'rm -rf "$files"' EXIT
readonly files

# The other computers may have another kind of processor. The client is the second last argument.
if [[ ${*: -1} == *@* ]]; then
	client=${*: -2:1}
	case $(ssh "$client" uname -m) in
		x86_64) architecture=amd64 ;;
		aarch64) architecture=arm64 ;;
		*) echo "$client has an unknown kind of processor" >&2; exit 2 ;;
	esac
	export GOOS=linux GOARCH=$architecture
fi

# build puts the programs of this VPN from a directory with its source into another.
build() { CGO_ENABLED=0 go build -C "$1" -buildvcs=false -o "$2/" ./cmd/meshd ./cmd/meshctl ./cmd/mesh-control; }

vpns=()
if [ -n "${COMMITS:-}" ]; then
	for commit in $COMMITS; do
		mkdir -p "$files/source/$commit" "$files/$commit"
		git archive "$commit" | tar -C "$files/source/$commit" -x
		build "$files/source/$commit" "$files/$commit"
		vpns+=(-vpn "$commit=$files/$commit")
	done
else
	mkdir "$files/mesh-vpn"
	build . "$files/mesh-vpn"
	CGO_ENABLED=0 go build -C tools -o "$files/wireguard-go" golang.zx2c4.com/wireguard
	vpns=(-vpn none -vpn kernel -vpn "wireguard-go=$files" -vpn "mesh-vpn=$files/mesh-vpn")
fi

GOOS='' GOARCH='' go run ./lab/bench "${vpns[@]}" "$@" | tee "$files/results.txt"
echo
GOOS='' GOARCH='' go tool -modfile=tools/go.mod benchstat -col /vpn "$files/results.txt"
