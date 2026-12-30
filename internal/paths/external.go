package paths

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/probe"
	"github.com/Parthi-bun/mesh-vpn/internal/stun"
)

const (
	// externalInterval is how often to ask for the external address. It is less than the 30
	// seconds after which some NATs would forget the socket and give it another port.
	externalInterval = 20 * time.Second
	// minExternalInterval is how long to wait after the first question without an answer, and then
	// twice as long each time. A new network may need a moment until everything works.
	minExternalInterval = time.Second

	lookupTimeout = 5 * time.Second
	stunAttempts  = 3
	stunTimeout   = 500 * time.Millisecond // Per attempt.
)

// externalAddresses are the addresses that the internet sees this node at. They aren't valid
// as long as they are unknown.
type externalAddresses struct{ ipv4, ipv6 netip.AddrPort }

// watchExternalAddress asks the STUN server, again and again, until ctx is cancelled.
func (c *Conn) watchExternalAddress(ctx context.Context) {
	if c.config.STUNServer == "" {
		return
	}
	for ctx.Err() == nil {
		// If there is a reason to look again, the answer to the last question isn't worth
		// waiting for. It may have been asked in a network that is gone.
		here, giveUp := context.WithCancel(ctx)
		var asking sync.WaitGroup
		asking.Go(func() { c.keepAsking(here) })
		select {
		case <-ctx.Done():
		case <-c.lookAgain:
		}
		giveUp()
		asking.Wait()
	}
}

// keepAsking asks for the external address until ctx is cancelled, and more often as long as there
// is no answer.
func (c *Conn) keepAsking(ctx context.Context) {
	retry := minExternalInterval
	for ctx.Err() == nil {
		interval := externalInterval
		if c.findExternalAddress(ctx) {
			retry = minExternalInterval
		} else {
			interval, retry = retry, min(2*retry, externalInterval)
		}
		select {
		case <-ctx.Done():
		case <-time.After(interval):
		}
	}
}

// findExternalAddress reports whether there was an answer.
func (c *Conn) findExternalAddress(ctx context.Context) bool {
	var asking sync.WaitGroup
	var found atomic.Bool
	for _, server := range c.findServer(ctx) {
		asking.Go(func() {
			if address := c.ask(ctx, server); address.IsValid() {
				c.setExternal(address)
				found.Store(true)
			}
		})
	}
	asking.Wait()
	return found.Load()
}

// findServer returns up to one IPv4 and one IPv6 address of the STUN server.
func (c *Conn) findServer(ctx context.Context) []netip.AddrPort {
	host, portText, err := net.SplitHostPort(c.config.STUNServer)
	if err != nil {
		c.log.Error("can't find out the external address", "error", err)
		return nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		c.log.Error("can't find out the external address", "error", err)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		c.log.Debug("can't find out the external address", "error", err)
		return nil
	}
	var servers []netip.AddrPort
	for _, ip := range ips {
		ip = ip.Unmap()
		sameFamily := func(s netip.AddrPort) bool { return s.Addr().Is4() == ip.Is4() }
		if !slices.ContainsFunc(servers, sameFamily) {
			servers = append(servers, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	return servers
}

// ask returns the address that a STUN server sees this node at. It isn't valid if there is no
// answer.
func (c *Conn) ask(ctx context.Context, server netip.AddrPort) netip.AddrPort {
	var request stun.Request
	rand.Read(request.ID[:])
	answer := make(chan netip.AddrPort, stunAttempts)
	c.mu.Lock()
	c.questions[request.ID] = answer
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.questions, request.ID)
	}()
	for range stunAttempts {
		c.sendDirect(server, request.Marshal())
		select {
		case address := <-answer:
			return address
		case <-ctx.Done():
			return netip.AddrPort{}
		case <-time.After(stunTimeout):
		}
	}
	return netip.AddrPort{}
}

// receiveAnswer reports whether a datagram was from a STUN server.
func (c *Conn) receiveAnswer(datagram []byte) bool {
	if !stun.IsMessage(datagram) {
		return false // Almost every datagram is for the tunnel.
	}
	response, err := stun.ParseResponse(datagram)
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if answer := c.questions[response.ID]; answer != nil {
		select {
		case answer <- response.Mapped:
		default: // Someone sends answers faster than there are questions.
		}
	}
	return true
}

// setExternal remembers an external address. If it is new, the peers have to know.
func (c *Conn) setExternal(address netip.AddrPort) {
	c.mu.Lock()
	known := &c.external.ipv4
	if address.Addr().Is6() {
		known = &c.external.ipv6
	}
	changed := *known != address
	*known = address
	c.mu.Unlock()
	if !changed {
		return
	}
	c.log.Info("external address found", "address", address)
	for _, p := range c.peers.Load().byKey {
		p.addressChanged()
	}
}

// candidates returns the addresses at which this node might be reachable, starting with the
// most promising ones.
func (c *Conn) candidates() []netip.AddrPort {
	c.mu.Lock()
	candidates := []netip.AddrPort{c.external.ipv4, c.external.ipv6}
	c.mu.Unlock()
	local, err := c.config.LocalAddresses()
	if err != nil {
		c.log.Warn("can't find out the local addresses", "error", err)
	}
	for _, ip := range local {
		address := netip.AddrPortFrom(ip, c.config.Port)
		if !slices.Contains(candidates, address) {
			candidates = append(candidates, address)
		}
	}
	candidates = slices.DeleteFunc(candidates, func(a netip.AddrPort) bool { return !c.usable(a) })
	c.mu.Lock()
	defer c.mu.Unlock()
	c.own = candidates
	return candidates[:min(len(candidates), probe.MaxAddresses)]
}

// usable reports whether an address could belong to a node. Peers can suggest any address, so
// this also keeps them from having this node send packets where it shouldn't.
func (c *Conn) usable(address netip.AddrPort) bool {
	ip := address.Addr()
	return address.Port() != 0 && ip.IsGlobalUnicast() && !c.config.Mesh.Contains(ip) && !standIns.Contains(ip)
}

// isOwn reports whether an address leads back to this node. Peers can suggest such an address
// without meaning to: many home networks use the same few private addresses.
func (c *Conn) isOwn(address netip.AddrPort) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.own, address)
}

// systemAddresses returns the addresses of all network interfaces, except those of other VPNs.
func systemAddresses() ([]netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for _, i := range interfaces {
		addresses, err := i.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", i.Name, err)
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			if ip := prefix.Addr().Unmap(); !inOtherVPN(i, ip) {
				ips = append(ips, ip)
			}
		}
	}
	return ips, nil
}

// sharedSpace is meant for the networks of internet providers, but VPNs use it as well.
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// inOtherVPN reports whether an address only exists inside another VPN. A path to it would lead through that
// VPN, which encrypts everything a second time. If the other one looks for paths in the same way, each of the
// two could even end up sending its packets through the other.
//
// The interface of a VPN is point-to-point. Those of some modems are too, but if other computers can reach
// anything there, it is a public address.
func inOtherVPN(i net.Interface, ip netip.Addr) bool {
	if strings.HasPrefix(i.Name, "zt") {
		return true // ZeroTier's look like Ethernet.
	}
	return i.Flags&net.FlagPointToPoint != 0 && (ip.IsPrivate() || sharedSpace.Contains(ip))
}
