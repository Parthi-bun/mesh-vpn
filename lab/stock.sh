#!/usr/bin/env bash
# Joins two network namespaces with the kernel's own WireGuard, pings across the
# tunnel, and prints the decoded handshake. It proves that the environment works
# and shows the exact messages that meshd has to reproduce.
#
# Needs root on Linux. On macOS: lab/vm.sh run lab/stock.sh
set -euo pipefail

work=$(mktemp -d)
readonly work
readonly id=$$
readonly alice=stock-a-$id bob=stock-b-$id
readonly capture=$work/handshake.pcap

cleanup() {
	ip netns delete "$alice" 2>/dev/null || true
	ip netns delete "$bob" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT

# Two namespaces joined by a virtual cable, which stands in for the internet.
ip netns add "$alice"
ip netns add "$bob"
ip link add "va$id" netns "$alice" type veth peer name "vb$id" netns "$bob"
ip -n "$alice" address add 192.0.2.1/24 dev "va$id"
ip -n "$bob" address add 192.0.2.2/24 dev "vb$id"
ip -n "$alice" link set "va$id" up
ip -n "$bob" link set "vb$id" up

umask 077
wg genkey | tee "$work/alice.key" | wg pubkey >"$work/alice.pub"
wg genkey | tee "$work/bob.key" | wg pubkey >"$work/bob.pub"

ip -n "$alice" link add wg0 type wireguard
ip netns exec "$alice" wg set wg0 \
	private-key "$work/alice.key" \
	peer "$(<"$work/bob.pub")" endpoint 192.0.2.2:51820 allowed-ips 10.0.0.2/32

ip -n "$bob" link add wg0 type wireguard
ip netns exec "$bob" wg set wg0 \
	listen-port 51820 private-key "$work/bob.key" \
	peer "$(<"$work/alice.pub")" allowed-ips 10.0.0.1/32

ip -n "$alice" address add 10.0.0.1/24 dev wg0
ip -n "$bob" address add 10.0.0.2/24 dev wg0
ip -n "$alice" link set wg0 up
ip -n "$bob" link set wg0 up

# A handshake, its response, and three pings each way make eight packets.
ip netns exec "$bob" tcpdump -i "vb$id" -U -c 8 -w "$capture" udp 2>"$work/tcpdump.log" &
readonly tcpdump_pid=$!
until grep -q 'listening on' "$work/tcpdump.log"; do sleep 0.05; done

ip netns exec "$alice" ping -c 3 -i 0.2 -W 2 10.0.0.2
wait "$tcpdump_pid"

echo
echo "Packets on the wire:"
tshark -r "$capture" 2>/dev/null
echo
echo "Handshake fields:"
tshark -r "$capture" -Y 'wg.type == 1 || wg.type == 2' -O wg 2>/dev/null | grep -v '^Frame\|^Ethernet\|^Internet\|^User\|^$'
