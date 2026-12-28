package netlab

import (
	"bytes"
	"cmp"
	_ "embed"
	"fmt"
	"net/netip"
	"os/exec"
	"testing"
	"text/template"
	"time"
)

// Behaviour says which parts of the remote endpoint matter to a NAT, in the terms of
// RFC 4787.
type Behaviour int

const (
	// EndpointIndependent treats all remote endpoints alike.
	EndpointIndependent Behaviour = iota
	// AddressDependent tells remote addresses apart, but not their ports.
	AddressDependent
	// AddressAndPortDependent tells remote addresses and ports apart.
	AddressAndPortDependent
)

func (b Behaviour) String() string {
	return [...]string{"endpoint-independent", "address-dependent", "address-and-port-dependent"}[b]
}

// NAT describes how a router treats the hosts behind it.
type NAT struct {
	// Mapping says when packets from one internal port share an external port. Of the
	// three behaviours, AddressDependent isn't supported: it is rare, and it is as hard
	// to traverse as AddressAndPortDependent.
	Mapping Behaviour
	// Filtering says who may send to an external port: anyone, or only the remote
	// addresses, or addresses and ports, that it has sent to.
	Filtering Behaviour
	// OnlyHTTPS blocks everything except TCP connections to port 443, which leaves
	// nothing for the two behaviours above to apply to.
	OnlyHTTPS bool
	// Hairpin lets hosts behind the router reach each other through its external address.
	// Those packets aren't filtered.
	Hairpin bool
	// Timeout is how long an unused UDP mapping lasts. The default is 30 seconds, which
	// is shorter than RFC 4787 allows but common in practice.
	Timeout time.Duration
	// LAN is the network behind the router. The default is 192.168.1.0/24.
	LAN netip.Prefix
}

// Router connects a network of its own to an outer one, and hides it behind a NAT.
type Router struct {
	*Host // Its place in the outer network.
	LAN   *Network
	nat   NAT
}

//go:embed nat.nft
var natRules string

var natTemplate = template.Must(template.New("nat.nft").Option("missingkey=error").Parse(natRules))

// Router attaches a router to the network.
func (n *Network) Router(t *testing.T, nat NAT) *Router {
	t.Helper()
	if nat.Mapping == AddressDependent {
		t.Fatal("address-dependent mapping is not supported")
	}
	timeout := cmp.Or(nat.Timeout, 30*time.Second)
	if timeout < time.Second || timeout%time.Second != 0 {
		t.Fatalf("the kernel can't time out a mapping after %s, only after whole seconds", timeout)
	}
	seconds := int(timeout.Seconds())
	prefix := cmp.Or(nat.LAN, netip.MustParsePrefix("192.168.1.0/24"))

	router := &Router{Host: n.Host(t), nat: nat}
	router.LAN = newNetwork(t, router.Namespace, prefix)
	router.LAN.router = router
	router.LAN.gateway = router.LAN.next(t)
	router.Addr(t, lan, netip.PrefixFrom(router.LAN.gateway, prefix.Bits()).String())

	var rules bytes.Buffer
	if err := natTemplate.Execute(&rules, map[string]any{
		"External":      router.IP,
		"Timeout":       seconds,
		"OnlyHTTPS":     nat.OnlyHTTPS,
		"OnePort":       nat.Mapping == EndpointIndependent,
		"LAN":           prefix,
		"Hairpin":       nat.Hairpin,
		"AcceptAnyone":  nat.Filtering == EndpointIndependent,
		"AcceptAddress": nat.Filtering == AddressDependent,
	}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", router.Name, "nft", "-f", "-")
	cmd.Stdin = &rules
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", cmd, err, out)
	}
	// The kernel tracks each flow as well. It has one timeout for flows without an answer
	// and another for the rest. These settings exist once the rules above are loaded.
	for _, setting := range []string{
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.lan.send_redirects=0", // A hairpin is not a detour.
		fmt.Sprintf("net.netfilter.nf_conntrack_udp_timeout=%d", seconds),
		fmt.Sprintf("net.netfilter.nf_conntrack_udp_timeout_stream=%d", seconds),
	} {
		router.Run(t, "sysctl", "-qw", setting)
	}
	return router
}

// Restart makes the router forget everything about current connections, as if somebody had
// pulled the plug.
func (r *Router) Restart(t *testing.T) {
	t.Helper()
	// Nothing may get through in the meantime, or it would bring back an old mapping.
	r.Run(t, "nft", "add table ip off; add chain ip off packets { type filter hook prerouting priority raw; policy drop; }")
	forget := "flush map ip nat ports; flush map ip nat hosts; flush set ip nat contacted;"
	if r.nat.Mapping == EndpointIndependent {
		forget += "flush set ip nat choosing"
	}
	r.Run(t, "nft", forget)
	r.Run(t, "conntrack", "--flush")
	r.Run(t, "nft", "delete table ip off")
}

// BlockUDP makes the router drop all forwarded UDP packets without telling anybody, except
// those to or from port 443. The returned function ends that.
func (r *Router) BlockUDP(t *testing.T) (unblock func()) {
	t.Helper()
	r.Run(t, "nft", "add table ip block; add chain ip block packets { type filter hook forward priority 10; }; "+
		"add rule ip block packets udp sport != 443 udp dport != 443 drop")
	return func() {
		t.Helper()
		r.Run(t, "nft", "delete table ip block")
	}
}

// Mappings lists which ports the router has given to whom, and for how much longer.
func (r *Router) Mappings(t *testing.T) string {
	t.Helper()
	return r.Run(t, "nft", "list", "map", "ip", "nat", "ports") + r.Run(t, "nft", "list", "set", "ip", "nat", "contacted")
}
