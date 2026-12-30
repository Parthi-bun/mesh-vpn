package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// vpn is a way to connect two computers.
type vpn struct {
	name string
	// connect makes the connection, and returns the server's address inside it.
	connect func(ctx context.Context, client, server *machine) (string, error)
	isMesh  bool // Whether it is a version of this project's VPN.
}

// newVPN returns the VPN with a certain name. The directory contains the programs that it needs.
func newVPN(name, programs string) vpn {
	switch name {
	case "none":
		return vpn{name: name, connect: func(_ context.Context, _, server *machine) (string, error) {
			return server.address, nil
		}}
	case "kernel":
		return vpn{name: name, connect: wireGuard{device: "kernel", network: "10.1.0.", port: 51820}.connect}
	case "wireguard-go":
		return vpn{name: name, connect: wireGuard{"go", "10.2.0.", 51821, programs}.connect}
	}
	return vpn{name, mesh{programs}.connect, true}
}

// wireGuard is an implementation that is controlled with the wg command.
type wireGuard struct {
	device   string // How the names of its network interfaces start.
	network  string // How the addresses inside it start.
	port     int
	programs string // Where wireguard-go is, or empty for the implementation in the kernel.
}

func (w wireGuard) connect(ctx context.Context, client, server *machine) (string, error) {
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	if err := w.start(ctx, server, w.network+"2", serverKey, client, w.network+"1", clientKey.PublicKey()); err != nil {
		return "", err
	}
	if err := w.start(ctx, client, w.network+"1", clientKey, server, w.network+"2", serverKey.PublicKey()); err != nil {
		return "", err
	}
	return w.network + "2", nil
}

// start sets up one end.
func (w wireGuard) start(ctx context.Context, m *machine, address string, key *ecdh.PrivateKey,
	peer *machine, peerAddress string, peerKey *ecdh.PublicKey) error {
	device := w.device + "-" + m.role
	create := `ip link add "$1" type wireguard`
	if w.programs != "" {
		programs, err := m.install(ctx, w.programs, "wireguard-go")
		if err != nil {
			return err
		}
		create = quote(programs+"/wireguard-go") + ` "$1"`
	}
	// This also ends wireguard-go.
	m.atEnd(`if ip link show "$1" >/dev/null 2>&1; then ip link delete "$1"; fi`, device)
	if _, err := m.run(ctx, create, device); err != nil {
		return err
	}
	config := fmt.Sprintf(`[Interface]
PrivateKey = %s
ListenPort = %d

[Peer]
PublicKey = %s
AllowedIPs = %s/32
Endpoint = %s:%d
`, base64.StdEncoding.EncodeToString(key.Bytes()), w.port,
		base64.StdEncoding.EncodeToString(peerKey.Bytes()), peerAddress, peer.address, w.port)
	_, err := m.feed(ctx, config, `
		wg setconf "$1" /dev/stdin
		ip address add "$2/24" dev "$1"
		ip link set "$1" mtu 1420 up`, device, address)
	return err
}

// mesh is this project's VPN. The coordination server runs on the same computer as the server.
type mesh struct{ programs string }

// These scripts do what the README tells people to do. $1 is the directory with the programs, and
// $2 the one for files.
const (
	// startMesh prints the server's address in the mesh, and a join key for the client. $3 is the
	// server's address outside.
	startMesh = `
		programs=$1; cd "$2"
		admin() { action=$1; shift; "$programs/meshctl" admin "$action" -file admin.json "$@"; }
		invite() { admin invite "$1" | grep -o 'mesh://[^ ]*'; }

		key=$(admin init | head -n 1)
		"$programs/mesh-control" -admin "$key" -host "$3:8443" -data control >control.log 2>&1 &
		echo $! >control.pid
		until address=$(grep -o 'mesh://[^ ]*' control.log); do kill -0 $!; sleep 0.1; done
		admin connect "$address" >/dev/null
		echo '{"rules": [{"from": ["*"], "to": ["*"], "allow": ["*"]}]}' >policy.json
		admin policy policy.json >/dev/null
		invite server | "$programs/meshctl" up -state node | awk '{ print $NF }'
		invite client`

	// joinMesh ends when there is a direct path to the server. $3 is its address in the mesh.
	joinMesh = `
		"$1/meshctl" up -state "$2/node" >/dev/null
		ping -c 5 -i 0.2 "$3" >/dev/null
		"$1/meshctl" status -state "$2/node" | grep -q 'direct to'`
)

func (v mesh) connect(ctx context.Context, client, server *machine) (string, error) {
	programs, err := server.install(ctx, v.programs, "mesh-control", "meshctl", "meshd")
	if err != nil {
		return "", err
	}
	server.stopAtEnd("control.pid")
	server.atEnd(`"$1/meshctl" down -state "$2/node" >&2`, programs, server.files)
	output, err := server.run(ctx, startMesh, programs, server.files, server.address)
	if err != nil {
		return "", err
	}
	address, key, _ := strings.Cut(output, "\n")

	programs, err = client.install(ctx, v.programs, "meshctl", "meshd")
	if err != nil {
		return "", err
	}
	client.atEnd(`"$1/meshctl" down -state "$2/node" >&2`, programs, client.files)
	if _, err := client.feed(ctx, key, joinMesh, programs, client.files, address); err != nil {
		return "", err
	}
	return address, nil
}
