package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/coordinator"
	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/jsonfile"
	"github.com/Parthi-bun/mesh-vpn/internal/membership"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
	"github.com/Parthi-bun/mesh-vpn/internal/signed"
)

// patience is how long tests wait for something that should happen, and calm how long they
// watch that something doesn't.
const (
	patience = 10 * time.Second
	calm     = 300 * time.Millisecond
)

// mesh is a mesh whose members all run in this process. Only their network interfaces are
// not real.
type mesh struct {
	*testing.T
	admin       signed.PrivateKey
	logs        logs
	coordinator *coordinator.Coordinator
	certificate tls.Certificate
	server      control.Server
	stopServer  func()
}

func newMesh(t *testing.T) *mesh {
	t.Helper()
	m := &mesh{T: t, admin: signed.GenerateKey()}
	m.logs.keepOut("the administrator's key", m.admin[:])
	dir := t.TempDir()
	var err error
	m.coordinator, err = coordinator.Open(t.Context(), filepath.Join(dir, "mesh.db"), m.admin.Public(), m.logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		m.coordinator.Close()
		m.logs.check(t)
	})
	m.certificate, m.server.Fingerprint, err = coordinator.LoadCertificate(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := m.certificate.PrivateKey.(*ecdsa.PrivateKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m.logs.keepOut("the server's key", serverKey)
	m.server.Host = "127.0.0.1:0"
	m.serve(m.coordinator.Handler(m.server.Fingerprint))
	return m
}

// serve starts a server with the address and key that the nodes know. What it does is up
// to the handler.
func (m *mesh) serve(handler http.Handler) {
	m.Helper()
	listener, err := net.Listen("tcp", m.server.Host)
	if err != nil {
		m.Fatal(err)
	}
	m.server.Host = listener.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	server := &http.Server{
		Handler:     handler,
		BaseContext: func(net.Listener) context.Context { return ctx }, // Ends relay connections.
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{m.certificate}},
		ErrorLog:    slog.NewLogLogger(m.logs.logger().Handler(), slog.LevelDebug),
	}
	var serving sync.WaitGroup
	serving.Go(func() { server.ServeTLS(listener, "", "") })
	m.stopServer = sync.OnceFunc(func() {
		cancel()
		server.Close()
		serving.Wait()
	})
	m.Cleanup(m.stopServer)
}

func (m *mesh) client() *control.Client { return control.NewClient(m.server) }

func (m *mesh) setPolicy(p policy.Policy) signed.Document {
	m.Helper()
	document, err := policy.Sign(m.admin, p)
	if err != nil {
		m.Fatal(err)
	}
	if err := m.client().SetPolicy(m.Context(), document); err != nil {
		m.Fatal(err)
	}
	return document
}

func (m *mesh) invite(name, address string) control.JoinKey {
	m.Helper()
	document, key, err := membership.SignInvite(m.admin, membership.Invite{
		Name: name, Address: netip.MustParsePrefix(address), Expires: time.Now().Add(time.Hour),
	})
	if err != nil {
		m.Fatal(err)
	}
	if err := m.client().AddInvite(m.Context(), document); err != nil {
		m.Fatal(err)
	}
	m.logs.keepOut("an invite's key", key[:])
	return control.JoinKey{Server: m.server, Admin: m.admin.Public(), Invite: key}
}

// testNode is a member of the mesh, seen from the applications on it.
type testNode struct {
	*testing.T
	logs    *logs
	dir     string
	address netip.Addr
	tun     *fakeTUN
	members atomic.Pointer[map[string]netip.Addr] // By name.
	// moves tells the node that it is in another network now, and for how long it was asleep.
	moves  chan time.Duration
	asleep atomic.Int64 // For how many nanoseconds in total.
	stop   func()
}

// newDir returns a directory whose path is short enough for a socket.
func newDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// join adds a node to the mesh and starts it.
func (m *mesh) join(name, address string) *testNode {
	m.Helper()
	n := &testNode{T: m.T, logs: &m.logs, dir: newDir(m.T), address: netip.MustParsePrefix(address).Addr()}
	if err := Join(m.Context(), n.dir, m.invite(name, address)); err != nil {
		m.Fatal(err)
	}
	i, err := readIdentity(n.dir)
	if err != nil {
		m.Fatal(err)
	}
	m.logs.keepOut("a node's key", i.PrivateKey)
	m.logs.keepOut("a node's token", i.Token)
	n.start()
	return n
}

// start runs the node until stop is called, or the test ends.
func (n *testNode) start() {
	n.Helper()
	n.tun, n.moves = newFakeTUN(), make(chan time.Duration)
	config := n.config(n.tun)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, config) }()
	n.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			n.Errorf("Run() = %v", err)
		}
	})
	n.Cleanup(n.stop)
}

func (n *testNode) config(tun *fakeTUN) Config {
	return Config{
		Dir:          n.dir,
		MTU:          1420,
		OpenTUN:      func(netip.Prefix) (device.TUN, error) { return tun, nil },
		SetMembers:   func(members map[string]netip.Addr) { n.members.Store(&members) },
		WatchNetwork: n.watchNetwork,
		TimeAsleep:   func() time.Duration { return time.Duration(n.asleep.Load()) },
		Log:          n.logs.logger(),
	}
}

func (n *testNode) watchNetwork(ctx context.Context, changed func(slept time.Duration)) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case slept := <-n.moves:
			n.asleep.Add(int64(slept))
			changed(slept)
		}
	}
}

// mustKnow requires that the node knows the names of certain members, and no others.
func (n *testNode) mustKnow(members map[string]*testNode) {
	n.Helper()
	want := make(map[string]netip.Addr)
	for name, member := range members {
		want[name] = member.address
	}
	if got := *n.members.Load(); !maps.Equal(got, want) {
		n.Errorf("the node knows the names %v, want %v", got, want)
	}
}

// waitUntil waits for a node to reach a certain state.
func (n *testNode) waitUntil(what string, reached func(Status) bool) {
	n.Helper()
	var status Status
	var err error
	for start := time.Now(); time.Since(start) < patience; time.Sleep(10 * time.Millisecond) {
		if status, err = GetStatus(n.Context(), n.dir); err == nil && reached(status) {
			return
		}
	}
	n.Fatalf("waited in vain until %s. Status: %+v, error: %v", what, status, err)
}

// hasPeers requires that the peers are online, and that they can be reached.
func hasPeers(count int) func(Status) bool {
	return func(s Status) bool {
		offline := func(p Peer) bool { return !p.Online }
		return s.Connected && s.Relay && len(s.Peers) == count && !slices.ContainsFunc(s.Peers, offline)
	}
}

// hasPath requires a direct path to the first peer.
func hasPath(s Status) bool { return s.Peers[0].Direct.IsValid() }

func hasPolicy(version uint64) func(Status) bool {
	return func(s Status) bool { return s.PolicyVersion == version }
}

// send has an application send a UDP packet.
func (n *testNode) send(to *testNode, fromPort, toPort uint16) {
	packet := make([]byte, 28)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	packet[8], packet[9] = 64, 17
	copy(packet[12:], n.address.AsSlice())
	copy(packet[16:], to.address.AsSlice())
	binary.BigEndian.PutUint16(packet[20:], fromPort)
	binary.BigEndian.PutUint16(packet[22:], toPort)
	binary.BigEndian.PutUint16(packet[24:], 8)
	n.tun.outgoing <- packet
}

// receives reports whether a packet for a port arrives in time.
func (n *testNode) receives(port uint16, timeout time.Duration) bool {
	deadline := time.After(timeout)
	for {
		select {
		case packet := <-n.tun.incoming:
			if binary.BigEndian.Uint16(packet[22:]) == port {
				return true
			}
		case <-deadline:
			return false
		}
	}
}

func (n *testNode) mustReach(to *testNode, fromPort, toPort uint16) {
	n.Helper()
	n.send(to, fromPort, toPort)
	if !to.receives(toPort, patience) {
		n.Fatalf("%v can't reach port %d of %v", n.address, toPort, to.address)
	}
}

func (n *testNode) mustNotReach(to *testNode, fromPort, toPort uint16) {
	n.Helper()
	n.send(to, fromPort, toPort)
	if to.receives(toPort, calm) {
		n.Fatalf("%v can reach port %d of %v", n.address, toPort, to.address)
	}
}

// fakeTUN is a network interface without an operating system behind it.
type fakeTUN struct {
	outgoing, incoming chan []byte
	closed             chan struct{}
	close              func()
}

func newFakeTUN() *fakeTUN {
	t := &fakeTUN{outgoing: make(chan []byte, 100), incoming: make(chan []byte, 100), closed: make(chan struct{})}
	t.close = sync.OnceFunc(func() { close(t.closed) })
	return t
}

func (t *fakeTUN) Read(add func(size int) []byte) error {
	select {
	case packet := <-t.outgoing:
		copy(add(len(packet)), packet)
		return nil
	case <-t.closed:
		return os.ErrClosed
	}
}

func (t *fakeTUN) Write(packets [][]byte) (failed int, err error) {
	for i, packet := range packets {
		select {
		case t.incoming <- bytes.Clone(packet):
		case <-t.closed:
			return len(packets) - i, os.ErrClosed
		}
	}
	return 0, nil
}

func (t *fakeTUN) Close() error { t.close(); return nil }

// allowDNS lets everyone connect to port 53 of everyone.
var allowDNS = []policy.Rule{{From: []string{"*"}, To: []string{"*"}, Allow: []string{"udp:53"}}}

func TestMesh(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, phone, web := m.join("laptop", "10.90.0.1/16"), m.join("phone", "10.90.0.2/16"), m.join("web", "10.90.0.3/16")
	nodes := []*testNode{laptop, phone, web}
	for _, n := range nodes {
		n.waitUntil("both tunnels require post-quantum keys", func(s Status) bool {
			return hasPeers(2)(s) && !slices.ContainsFunc(s.Peers, func(p Peer) bool {
				return !p.PostQuantumRequired || p.PostQuantum
			})
		})
	}
	laptop.mustNotReach(web, 1000, 53) // Nothing is allowed without a policy.

	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	for _, n := range nodes {
		n.waitUntil("it has the policy", hasPolicy(1))
	}
	for _, from := range nodes {
		for _, to := range nodes {
			if from != to {
				from.mustReach(to, 1000, 53)
				to.mustReach(from, 53, 1000) // The answer.
				from.mustNotReach(to, 1000, 54)
			}
		}
	}
	laptop.waitUntil("it shows the tunnels", func(s Status) bool {
		return s.Name == "laptop" && s.Peers[0].Name == "phone" && s.Peers[1].Name == "web" &&
			s.Peers[1].Online && !s.Peers[1].LastHandshake.IsZero() && s.Peers[1].Received > 0 &&
			s.Peers[0].PostQuantum && s.Peers[1].PostQuantum
	})
}

// TestLegacyClaim finishes a join started before nodes advertised ML-KEM. The
// original claim stays on disk and both nodes agree to use ordinary WireGuard.
func TestLegacyClaim(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	key := m.invite("old", "10.90.0.1/16")
	old := &testNode{T: t, logs: &m.logs, dir: newDir(t), address: netip.MustParseAddr("10.90.0.1")}
	i, err := prepareIdentity(old.dir, key)
	if err != nil {
		t.Fatal(err)
	}
	own, err := noise.NewIdentity(noise.PrivateKey(i.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	i.Membership.Claim, err = signed.Sign(key.Invite, "claim v1", json.RawMessage(`{"publicKey":"`+own.PublicKey().String()+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonfile.Write(filepath.Join(old.dir, identityFile), i); err != nil {
		t.Fatal(err)
	}
	if err := Join(t.Context(), old.dir, key); err != nil {
		t.Fatal(err)
	}
	old.start()
	web := m.join("web", "10.90.0.2/16")
	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	for _, n := range []*testNode{old, web} {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	}
	old.mustReach(web, 1000, 53)
	web.mustReach(old, 53, 1000)
	for _, n := range []*testNode{old, web} {
		n.waitUntil("it shows an ordinary WireGuard session", func(s Status) bool {
			p := s.Peers[0]
			return !p.LastHandshake.IsZero() && !p.PostQuantumRequired && !p.PostQuantum
		})
	}
}

// TestPolicyChange withdraws one permission while two are in use.
func TestPolicyChange(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, web := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.3/16")
	web.waitUntil("it knows the other", hasPeers(1))
	laptop.waitUntil("it knows the other", hasPeers(1))
	both := []string{"udp:53", "udp:123"}
	m.setPolicy(policy.Policy{Version: 1, Rules: []policy.Rule{{From: []string{"laptop"}, To: []string{"web"}, Allow: both}}})
	web.waitUntil("it has the policy", hasPolicy(1))
	laptop.mustReach(web, 1000, 53)
	laptop.mustReach(web, 1000, 123)
	var before Status
	web.waitUntil("there is a tunnel", func(s Status) bool { before = s; return !s.Peers[0].LastHandshake.IsZero() })

	m.setPolicy(policy.Policy{Version: 2, Rules: []policy.Rule{{From: []string{"laptop"}, To: []string{"web"}, Allow: both[:1]}}})
	web.waitUntil("it has the new policy", hasPolicy(2))
	laptop.mustReach(web, 1000, 53)
	laptop.mustNotReach(web, 1000, 123)
	web.waitUntil("the tunnel is still the same", func(s Status) bool {
		return s.Peers[0].LastHandshake.Equal(before.Peers[0].LastHandshake)
	})
}

// TestServerAway restarts both nodes while the server is down.
func TestServerAway(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, web := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	for _, n := range []*testNode{laptop, web} {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	}
	laptop.mustReach(web, 1000, 53)
	laptop.waitUntil("there is a direct path", hasPath)
	web.waitUntil("there is a direct path", hasPath)

	m.stopServer()
	offline := func(s Status) bool { return !s.Connected && s.Problem != "" && len(s.Peers) == 1 }
	laptop.waitUntil("it notices", offline)
	laptop.mustReach(web, 1000, 53)
	for _, n := range []*testNode{laptop, web} {
		n.stop()
		n.start()
		n.waitUntil("it has started without the server", offline)
		n.mustKnow(map[string]*testNode{"laptop": laptop, "web": web})
	}
	laptop.mustReach(web, 1000, 53)
	laptop.mustNotReach(web, 1000, 54)
	for _, n := range []*testNode{laptop, web} {
		n.waitUntil("it remembered post-quantum support", func(s Status) bool {
			return s.Peers[0].PostQuantumRequired && s.Peers[0].PostQuantum
		})
	}

	m.serve(m.coordinator.Handler(m.server.Fingerprint))
	laptop.waitUntil("it is connected again", hasPeers(1))
}

// TestMove takes a laptop to another network, and then has it sleep. Its connections still look
// fine, but it must not rely on them any more. After an hour, that includes the tunnel.
func TestMove(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	m.stopServer()
	requests := make(chan string, 100)
	handler := m.coordinator.Handler(m.server.Fingerprint)
	m.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.URL.Path
		handler.ServeHTTP(w, r)
	}))
	laptop, web := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	for _, n := range []*testNode{laptop, web} {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	}
	laptop.mustReach(web, 1000, 53)
	for _, slept := range []time.Duration{0, time.Hour} {
		var before time.Time
		laptop.waitUntil("the tunnel has settled", func(s Status) bool {
			before = s.Peers[0].LastHandshake
			return s.Peers[0].PostQuantum
		})
		for len(requests) > 0 {
			<-requests
		}
		laptop.moves <- slept
		for missing := []string{control.WatchPath, control.RelayPath}; len(missing) > 0; {
			select {
			case path := <-requests:
				missing = slices.DeleteFunc(missing, func(p string) bool { return p == path })
			case <-time.After(patience):
				t.Fatalf("after %v of sleep: no new connection for %v", slept, missing)
			}
		}
		laptop.mustReach(web, 1000, 53)
		laptop.waitUntil("it is connected again", hasPeers(1))
		if slept > 0 {
			laptop.waitUntil("there is a new session", func(s Status) bool { return s.Peers[0].LastHandshake.After(before) })
		}
	}
}

// TestMoveDuringHandshake has a laptop send something to a computer that is off, and then move to
// another network. By then, the other one is back. The tunnel would only try again five seconds after
// its first attempt, which is too late.
func TestMoveDuringHandshake(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	laptop, web := m.join("laptop", "10.90.0.1/16"), m.join("web", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	for _, n := range []*testNode{laptop, web} {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	}
	web.stop()
	laptop.waitUntil("web is gone", func(s Status) bool { return !s.Peers[0].Online })
	start := time.Now()
	laptop.send(web, 1000, 53)
	time.Sleep(100 * time.Millisecond)
	web.start()
	web.waitUntil("it is back", hasPeers(1))
	laptop.moves <- 0
	if !web.receives(53, time.Until(start.Add(4500*time.Millisecond))) {
		t.Error("the laptop hasn't started another handshake after its move")
	}
}

// TestRetries has a node try in vain to connect. It does so less and less often, but at once
// after it has got into another network.
func TestRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		n := &node{}
		n.stay.Store(newStay(ctx))
		attempts := make(chan struct{})
		go n.keepTrying(ctx, func(error) {}, func(ctx context.Context, _ func()) error {
			select {
			case attempts <- struct{}{}:
			case <-ctx.Done():
			}
			return errors.New("no network")
		})
		nextAttempt := func() time.Duration {
			start := time.Now()
			<-attempts
			return time.Since(start)
		}

		nextAttempt()
		var pauses []time.Duration
		for range 10 {
			pauses = append(pauses, nextAttempt())
		}
		if first, last := pauses[0], pauses[9]; first > minRetryDelay || last < maxRetryDelay/2 || last > maxRetryDelay {
			t.Errorf("the pauses between attempts were %v", pauses)
		}

		time.Sleep(time.Millisecond) // This is in the middle of a pause.
		n.stay.Swap(newStay(ctx)).end(errMoved)
		if pause := nextAttempt(); pause != 0 {
			t.Errorf("the first attempt in another network came after %v", pause)
		}
		if pause := nextAttempt(); pause > minRetryDelay {
			t.Errorf("the second attempt in another network came %v later", pause)
		}
	})
}

// TestRevoked removes a stolen laptop.
func TestRevoked(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	key := m.invite("laptop", "10.90.0.1/16")
	laptop := &testNode{T: t, logs: &m.logs, dir: newDir(t), address: netip.MustParseAddr("10.90.0.1")}
	if err := Join(t.Context(), laptop.dir, key); err != nil {
		t.Fatal(err)
	}
	laptop.start()
	web := m.join("web", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	web.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	laptop.waitUntil("it knows the other", hasPeers(1))
	laptop.mustReach(web, 1000, 53)
	web.mustKnow(map[string]*testNode{"laptop": laptop, "web": web})

	m.setPolicy(policy.Policy{Version: 2, Rules: allowDNS, Revoked: []membership.ID{key.Invite.Public()}})
	web.waitUntil("the laptop is gone", hasPeers(0))
	web.mustKnow(map[string]*testNode{"web": web})
	laptop.mustNotReach(web, 1000, 53)
	laptop.waitUntil("it is refused by the server", func(s Status) bool { return !s.Connected })
}

// TestMaliciousServer replaces the server with one that has the same key and database, and
// tries to let a node of its own in.
func TestMaliciousServer(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	nodes := []*testNode{m.join("laptop", "10.90.0.1/16"), m.join("phone", "10.90.0.2/16"), m.join("web", "10.90.0.3/16")}
	oldPolicy := m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	m.setPolicy(policy.Policy{Version: 2, Rules: allowDNS[:0]})
	m.setPolicy(policy.Policy{Version: 3, Rules: []policy.Rule{{From: []string{"laptop"}, To: []string{"phone"}, Allow: []string{"udp:53"}}}})
	for _, n := range nodes {
		n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(2)(s) && hasPolicy(3)(s) })
	}
	nodes[0].mustReach(nodes[1], 1000, 53)
	nodes[0].waitUntil("there is a direct path", hasPath)
	m.stopServer()

	// The intruder is a perfectly good node, but of a mesh that the server has made up.
	own := newMesh(t)
	intruder := own.join("intruder", "10.90.0.66/16")
	intruder.waitUntil("it is running", hasPeers(0))
	i, err := readIdentity(intruder.dir)
	if err != nil {
		t.Fatal(err)
	}
	ownPolicy, err := policy.Sign(own.admin, policy.Policy{Version: 9, Rules: allowDNS})
	if err != nil {
		t.Fatal(err)
	}
	for name, lie := range map[string]signed.Document{"old policy": oldPolicy, "made-up policy": ownPolicy} {
		m.serve(lies(control.Network{Nodes: []control.Node{{Membership: i.Membership, Online: true}}, Policy: &lie}))
		for _, n := range nodes {
			n.waitUntil("it has seen through the "+name, func(s Status) bool {
				return s.Connected && len(s.Ignored) == 2 && len(s.Peers) == 2 && s.PolicyVersion == 3
			})
		}
		m.stopServer()
	}
	// The members that the server has kept quiet about are still there.
	nodes[0].mustReach(nodes[1], 1000, 53)
	nodes[1].mustNotReach(nodes[0], 1000, 53)
}

// lies answers every request to watch with the same network.
func lies(network control.Network) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewEncoder(w).Encode(network); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
}

// TestJoinChecksTheAnswer has the server answer with an invite from somebody else.
func TestJoinChecksTheAnswer(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	key := m.invite("laptop", "10.90.0.1/16")
	m.stopServer()
	forged, _, err := membership.SignInvite(signed.GenerateKey(), membership.Invite{Name: "laptop", Address: netip.MustParsePrefix("10.90.0.1/16")})
	if err != nil {
		t.Fatal(err)
	}
	m.serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(control.JoinResponse{Invite: forged})
	}))
	dir := filepath.Join(newDir(t), "state")
	if err := Join(t.Context(), dir, key); !errors.Is(err, signed.ErrSignature) {
		t.Errorf("Join() = %v, want %v", err, signed.ErrSignature)
	}
	if joined, err := Joined(dir); joined || err != nil {
		t.Errorf("Joined() = %t, %v", joined, err)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("others can look into the state directory: %v, %v", info.Mode(), err)
	}
}

// TestJoinIsRepeatable loses the server's first answer.
func TestJoinIsRepeatable(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	key, dir := m.invite("laptop", "10.90.0.1/16"), newDir(t)
	if err := Run(t.Context(), Config{Dir: dir}); !errors.Is(err, ErrNotJoined) {
		t.Errorf("Run() before joining = %v, want ErrNotJoined", err)
	}
	m.stopServer()
	m.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.coordinator.Handler(m.server.Fingerprint).ServeHTTP(w, r)
		panic(http.ErrAbortHandler) // Drops the answer, which is still in a buffer.
	}))
	if err := Join(t.Context(), dir, key); err == nil {
		t.Fatal("Join() succeeded without an answer")
	}
	m.stopServer()
	m.serve(m.coordinator.Handler(m.server.Fingerprint))
	if err := Join(t.Context(), dir, key); err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	if err := Join(t.Context(), dir, key); !errors.Is(err, ErrAlreadyJoined) {
		t.Errorf("third attempt: %v, want ErrAlreadyJoined", err)
	}
}

// TestTypoInJoinKey joins with a key that names the wrong administrator, and then with the
// right one.
func TestTypoInJoinKey(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	key, dir := m.invite("laptop", "10.90.0.1/16"), newDir(t)
	wrong := key
	wrong.Admin[0] ^= 1
	if err := Join(t.Context(), dir, wrong); !errors.Is(err, signed.ErrSignature) {
		t.Fatalf("Join() with the wrong administrator = %v", err)
	}
	if err := Join(t.Context(), dir, key); err != nil {
		t.Errorf("Join() with the right key = %v", err)
	}
}

// TestNoMemory has a node that can't write to its disk.
func TestNoMemory(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	n := &testNode{T: t, logs: &m.logs, dir: newDir(t), address: netip.MustParseAddr("10.90.0.1")}
	if err := Join(t.Context(), n.dir, m.invite("laptop", "10.90.0.1/16")); err != nil {
		t.Fatal(err)
	}
	// A directory can't be replaced by a file.
	if err := os.MkdirAll(filepath.Join(n.dir, networkFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	n.start()
	web := m.join("web", "10.90.0.3/16")
	m.setPolicy(policy.Policy{Version: 1, Rules: allowDNS})
	n.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	web.waitUntil("it knows everything", func(s Status) bool { return hasPeers(1)(s) && hasPolicy(1)(s) })
	web.mustReach(n, 1000, 53)
}

func TestStop(t *testing.T) {
	t.Parallel()
	m := newMesh(t)
	n := m.join("laptop", "10.90.0.1/16")
	n.waitUntil("it is running", hasPeers(0))
	if err := Run(t.Context(), Config{Dir: n.dir}); err == nil {
		t.Error("a second node could run in the same directory")
	}
	if err := Stop(t.Context(), n.dir); err != nil {
		t.Fatal(err)
	}
	select {
	case <-n.tun.closed:
	default:
		t.Error("Stop() returned before the interface was gone")
	}
	if _, err := GetStatus(t.Context(), n.dir); !errors.Is(err, ErrNotRunning) {
		t.Errorf("GetStatus() error = %v, want ErrNotRunning", err)
	}
	if err := Stop(t.Context(), n.dir); !errors.Is(err, ErrNotRunning) {
		t.Errorf("second Stop() error = %v, want ErrNotRunning", err)
	}
}
