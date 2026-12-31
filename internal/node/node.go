// Package node is the part of the VPN that runs on every member of a mesh. It keeps the
// tunnel and the packet filter in line with what the administrator has decided, which it
// hears from the coordination server.
//
// The server is only needed to learn about changes, to get in touch with a member for the
// first time, and as a relay where no direct path exists. Without it, the node carries on
// with what it knows, even after a restart.
package node

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/control"
	"github.com/Parthi-bun/mesh-vpn/internal/device"
	"github.com/Parthi-bun/mesh-vpn/internal/filter"
	"github.com/Parthi-bun/mesh-vpn/internal/jsonfile"
	"github.com/Parthi-bun/mesh-vpn/internal/metrics"
	"github.com/Parthi-bun/mesh-vpn/internal/netwatch"
	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/pace"
	"github.com/Parthi-bun/mesh-vpn/internal/paths"
	"github.com/Parthi-bun/mesh-vpn/internal/udp"
	"github.com/Parthi-bun/mesh-vpn/internal/version"
)

const (
	// After losing the server, a node waits before it tries again: longer each time, and not
	// exactly as long as others, so that they don't all come back in the same moment.
	minRetryDelay = time.Second
	maxRetryDelay = time.Minute

	// The server can send updateBurst updates at once, and then one per updateInterval. That is
	// a lot for a mesh, and a node needs a few in a row to reach a member that has only just
	// joined. But each is written to the disk, and a hostile server could send them without end.
	updateBurst    = 50
	updateInterval = 100 * time.Millisecond

	// saveInterval is the least time between two times of writing down new paths.
	saveInterval = 10 * time.Second
)

// Config says how to run a node.
type Config struct {
	// Dir contains the node's state. Join has to be called for it first.
	Dir string
	MTU int
	// OpenTUN creates the network interface with the node's address.
	OpenTUN func(address netip.Prefix) (device.TUN, error)
	// SetMembers receives the address of every member, this node included, by name. It is called
	// before OpenTUN, and again after every change. It may be nil.
	SetMembers func(map[string]netip.Addr)
	// MetricsAddress is where to serve the numbers in the status for Prometheus. It is an address of this
	// computer, which may be the one in the mesh, and a port. If it is empty, there are none.
	MetricsAddress string
	// Started is called once the node runs and can be asked for its status. It may be nil.
	Started func()
	// WatchNetwork calls changed when this computer gets into another network or wakes up, until
	// ctx is cancelled. If it is nil, the operating system is asked.
	WatchNetwork WatchNetwork
	// TimeAsleep returns for how long this computer has slept since some moment in the past. If
	// it is nil, the operating system is asked.
	TimeAsleep func() time.Duration
	Log        *slog.Logger
}

// WatchNetwork is a function like [netwatch.Watch].
type WatchNetwork func(ctx context.Context, changed func(slept time.Duration)) error

// node is a running node.
type node struct {
	dir      string
	identity identity
	port     uint16
	paths    *paths.Conn
	device   *device.Device
	filter   *filter.Filter
	log      *slog.Logger
	stay     atomic.Pointer[stay]
	// setMembers is the function from the Config, or one that does nothing.
	setMembers func(map[string]netip.Addr)

	mu        sync.Mutex
	view      *view
	ignored   []string // What the server last said that can't be trusted.
	connected bool
	problem   error // Why there is no connection to the server.
}

// stay is the time that this computer spends in one network. It ends with a move to another
// one, or with a sleep. Connections from before are of no use then, but nothing says so.
type stay struct {
	context.Context
	end context.CancelCauseFunc
}

var errMoved = errors.New("this computer is in another network now, or was asleep")

func newStay(ctx context.Context) *stay {
	here, end := context.WithCancelCause(ctx)
	return &stay{here, end}
}

// Run runs a node until ctx is cancelled or somebody calls Stop, neither of which is an
// error.
func Run(ctx context.Context, config Config) error {
	if config.WatchNetwork == nil {
		config.WatchNetwork = netwatch.Watch
	}
	if config.TimeAsleep == nil {
		config.TimeAsleep = netwatch.TimeAsleep
	}
	if config.SetMembers == nil {
		config.SetMembers = func(map[string]netip.Addr) {}
	}
	if config.Started == nil {
		config.Started = func() {}
	}
	unlock, err := lock(config.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	listener, err := listenLocal(config.Dir)
	if err != nil {
		return err
	}
	n, err := start(config)
	if err != nil {
		return errors.Join(err, listener.Close())
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	collect := func() []*metrics.Family { return n.status().Metrics() }
	if err := metrics.Start(ctx, config.MetricsAddress, collect, n.log); err != nil {
		stop() // This way, Run only closes everything.
		return errors.Join(err, n.device.Run(ctx), listener.Close())
	}
	n.stay.Store(newStay(ctx))
	var helpers sync.WaitGroup
	helpers.Go(n.paths.Run) // Until the device closes it.
	helpers.Go(func() { n.watchNetwork(ctx, config.WatchNetwork) })
	helpers.Go(func() { n.followServer(ctx) })
	helpers.Go(func() { n.useRelay(ctx) })
	helpers.Go(func() { n.savePaths(ctx) })
	helpers.Go(func() { serveLocal(ctx, listener, n.log, n.status, stop) })
	config.Started()
	err = n.device.Run(ctx)
	stop()
	helpers.Wait()
	n.save()
	return err
}

// start restores what the node remembers, and opens the tunnel.
func start(config Config) (*node, error) {
	i, err := readIdentity(config.Dir)
	if err != nil {
		return nil, err
	}
	n := &node{dir: config.Dir, identity: i, log: config.Log, setMembers: config.SetMembers}
	n.view, err = newView(i.Admin, i.Membership)
	if err != nil {
		return nil, fmt.Errorf("own membership: %w", err)
	}
	var last memory
	if err := jsonfile.Read(filepath.Join(n.dir, networkFile), &last); err != nil && !errors.Is(err, os.ErrNotExist) {
		// The server knows all this as well.
		n.log.Warn("starting without a memory of the mesh", "error", err)
		last = memory{}
	}
	n.view.restore(last)
	n.setMembers(n.view.addresses())

	address := n.view.self.Address
	n.filter = filter.New(address.Addr())
	n.filter.SetPeers(n.view.permissions())
	// Others may still use the port that the node had before.
	conn, err := udp.Listen(last.ListenPort)
	if err != nil && last.ListenPort != 0 {
		conn, err = udp.Listen(0)
	}
	if err != nil {
		return nil, err
	}
	n.port = conn.Port()
	own, err := noise.NewIdentity(noise.PrivateKey(i.PrivateKey))
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	n.paths = paths.New(paths.Config{
		Identity:   own,
		Socket:     conn,
		Port:       n.port,
		Mesh:       address.Masked(),
		STUNServer: i.Server.Host, // It uses the same number for TCP and UDP.
		Relayed: func(datagram []byte, source netip.AddrPort) {
			n.device.Receive(datagram, source) // There is no relay before the device exists.
		},
		Log: n.log,
	})
	n.paths.SetPeers(n.view.keys())
	for key, address := range last.Addresses {
		n.paths.Remember(key, address)
	}
	tunnel, err := config.OpenTUN(address)
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	n.device, err = device.New(device.Config{
		PrivateKey:     noise.PrivateKey(i.PrivateKey),
		Peers:          n.view.peers(n.paths.StandIn),
		MTU:            config.MTU,
		Filter:         n.filter,
		FixedEndpoints: true,
		TimeAsleep:     config.TimeAsleep,
	}, tunnel, n.paths, n.log)
	if err != nil {
		return nil, errors.Join(err, tunnel.Close(), conn.Close())
	}
	n.log.Info("tunnel is up", "name", n.view.self.Name, "address", address, "port", n.port, "peers", len(n.view.others()))
	n.reportOverlaps()
	n.save()
	return n, nil
}

// save remembers the mesh for the next start. The node works without it, so a full disk is
// no reason to stop.
func (n *node) save() {
	last := n.view.memory()
	last.ListenPort = n.port
	last.Addresses = n.paths.Remembered()
	if err := jsonfile.Write(filepath.Join(n.dir, networkFile), last); err != nil {
		n.log.Error("can't remember the mesh", "error", err)
	}
}

// watchNetwork has everything start over at once when this computer gets into another network or
// wakes up. Otherwise each part would first wait in vain for answers. It returns when ctx is
// cancelled.
func (n *node) watchNetwork(ctx context.Context, watch WatchNetwork) {
	err := watch(ctx, func(slept time.Duration) { n.moved(ctx, slept) })
	if ctx.Err() == nil {
		n.log.Warn("can only notice another network by the lack of answers", "error", err)
	}
}

// moved is the event that this computer is in another network, or was asleep for a while.
func (n *node) moved(ctx context.Context, slept time.Duration) {
	n.log.Info("starting over in another network", "slept", slept)
	n.reportOverlaps()
	// From here on, all paths have to prove themselves again, and whatever is sent before one
	// has done so is kept for the new connection to the relay.
	n.paths.Moved()
	// This may send handshakes, so it comes after the paths.
	n.device.StartOver()
	// This replaces the connections to the server and the relay. It comes last, because the
	// paths would take a new connection to the relay for the old one.
	n.stay.Swap(newStay(ctx)).end(errMoved)
}

// followServer keeps the node up to date until ctx is cancelled.
func (n *node) followServer(ctx context.Context) {
	client := control.NewClient(n.identity.Server)
	updates := pace.Pacer{Burst: updateBurst, Interval: updateInterval}
	n.keepTrying(ctx, n.disconnected, func(ctx context.Context, succeeded func()) error {
		return client.Watch(ctx, control.Token(n.identity.Token), func(network control.Network) {
			succeeded()
			if updates.Wait(ctx) == nil {
				n.update(network)
			}
		})
	})
}

// useRelay keeps the node connected to the relay until ctx is cancelled.
func (n *node) useRelay(ctx context.Context) {
	client := control.NewClient(n.identity.Server)
	failed := func(err error) { n.log.Warn("no connection to the relay", "error", err) }
	n.keepTrying(ctx, failed, func(ctx context.Context, succeeded func()) error {
		stream, err := client.Relay(ctx, control.Token(n.identity.Token))
		if err != nil {
			return err
		}
		succeeded()
		n.log.Info("connected to the relay")
		return n.paths.UseRelay(ctx, stream)
	})
}

// keepTrying repeats an attempt until ctx is cancelled, and says why each has failed. The pauses
// in between get longer, but start over after an attempt that has called succeeded. When this
// computer moves to another network, the attempt ends, and the next one follows at once.
func (n *node) keepTrying(ctx context.Context, failed func(error), attempt func(ctx context.Context, succeeded func()) error) {
	delay := minRetryDelay
	for ctx.Err() == nil {
		here := n.stay.Load()
		err := attempt(here, func() { delay = minRetryDelay })
		if ctx.Err() == nil {
			failed(cmp.Or(context.Cause(here), err))
		}
		select {
		case <-here.Done():
			delay = minRetryDelay
		case <-time.After(delay/2 + rand.N(delay/2)):
			delay = min(2*delay, maxRetryDelay)
		}
	}
}

// savePaths writes down where the others are whenever that changes, until ctx is cancelled.
func (n *node) savePaths(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.paths.Found():
		}
		n.mu.Lock()
		n.save()
		n.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(saveInterval):
		}
	}
}

func (n *node) disconnected(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.log.Warn("no connection to the server", "error", err)
	n.connected, n.problem = false, err
}

// update applies what the server says, as far as it can be trusted.
func (n *node) update(network control.Network) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.connected {
		n.log.Info("connected to the server")
	}
	n.connected, n.problem = true, nil

	ignored := n.view.update(network)
	if !slices.Equal(ignored, n.ignored) {
		n.ignored = ignored
		n.log.Warn("ignored a part of what the server says", "reasons", ignored)
	}
	// The filter goes first, so that it never lags behind a change that removes somebody.
	n.filter.SetPeers(n.view.permissions())
	n.paths.SetPeers(n.view.keys())
	if err := n.device.SetPeers(n.view.peers(n.paths.StandIn)); err != nil {
		n.log.Error("can't update the tunnel", "error", err)
	}
	n.setMembers(n.view.addresses())
	n.save()
}

// Status describes a running node.
type Status struct {
	Version       string         `json:"version"`              // Of meshd.
	Standalone    bool           `json:"standalone,omitempty"` // A single tunnel, with no mesh server.
	Name          string         `json:"name"`
	Address       netip.Addr     `json:"address"`
	Server        control.Server `json:"server,omitzero"`
	Connected     bool           `json:"connected"` // To the server.
	Problem       string         `json:"problem,omitempty"`
	Relay         bool           `json:"relay"`         // Whether there is a connection to it.
	PolicyVersion uint64         `json:"policyVersion"` // Zero if there is no policy.
	// Ignored lists what the server says that can't be trusted.
	Ignored  []string  `json:"ignored,omitempty"`
	Overlaps []Overlap `json:"overlaps,omitempty"`
	Peers    []Peer    `json:"peers"`
	// Drops counts the packets and messages that went no further, for every possible reason.
	Drops []device.Drop `json:"drops"`
}

// Peer describes another member of the mesh, and the tunnel to it.
type Peer struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
	Tags    []string   `json:"tags,omitempty"`
	Online  bool       `json:"online"` // According to the server.
	// InUse is false if nothing has been sent for a while. Then there is no path either.
	InUse bool `json:"inUse"`
	// Direct is the address that packets go to, or not valid if they go through the relay.
	Direct  netip.AddrPort `json:"direct"`
	Latency time.Duration  `json:"latency"` // Of the direct path, there and back.
	Search  time.Duration  `json:"search"`  // How long it took to find it.
	// LastHandshake is zero if there hasn't been one.
	LastHandshake time.Time `json:"lastHandshake"`
	// Handshakes is how many have led to a session, and HandshakeTimeouts how many of this node's own
	// have been given up without an answer.
	Handshakes        uint64 `json:"handshakes"`
	HandshakeTimeouts uint64 `json:"handshakeTimeouts"`
	// PostQuantumRequired follows from both signed claims. PostQuantum means the
	// tunnel can already carry traffic under the resulting key.
	PostQuantumRequired bool `json:"postQuantumRequired"`
	PostQuantum         bool `json:"postQuantum"`
	// Sent and Received count the bytes of encrypted packets.
	Sent     uint64 `json:"sent"`
	Received uint64 `json:"received"`
	// RelaySent and RelayReceived count the bytes of everything that has gone through the relay, which
	// includes handshakes.
	RelaySent     uint64 `json:"relaySent"`
	RelayReceived uint64 `json:"relayReceived"`
}

func (n *node) status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	status := Status{
		Version:       version.String(),
		Name:          n.view.self.Name,
		Address:       n.view.self.Address.Addr(),
		Server:        n.identity.Server,
		Connected:     n.connected,
		Relay:         n.paths.HasRelay(),
		PolicyVersion: n.view.policy.Version,
		Ignored:       n.ignored,
		Drops:         append(n.device.Drops(), device.Drop{Kind: "outgoing", Reason: "no path", Count: n.paths.Lost()}),
	}
	if n.problem != nil {
		status.Problem = n.problem.Error()
	}
	var err error
	if status.Overlaps, err = findOverlaps(n.view.self.Address); err != nil {
		n.log.Warn("can't look at the networks of this computer", "error", err)
	}
	tunnels := make(map[noise.PublicKey]device.PeerStatus)
	for _, tunnel := range n.device.Peers() {
		tunnels[tunnel.PublicKey] = tunnel
	}
	for _, member := range n.view.others() {
		tunnel, route := tunnels[member.PublicKey], n.paths.Route(member.PublicKey)
		status.Peers = append(status.Peers, describeTunnel(tunnel, Peer{
			Name:                member.Name,
			Address:             member.Address.Addr(),
			Tags:                member.Tags,
			Online:              n.view.online[member.ID],
			InUse:               route.InUse,
			Direct:              route.Direct,
			Latency:             route.Latency,
			Search:              route.Search,
			PostQuantumRequired: n.view.requiresPostQuantum(member),
			RelaySent:           route.RelaySent,
			RelayReceived:       route.RelayReceived,
		}))
	}
	slices.SortFunc(status.Peers, func(a, b Peer) int { return cmp.Compare(a.Name, b.Name) })
	return status
}
