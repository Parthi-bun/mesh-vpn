package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Parthi-bun/mesh-vpn/internal/noise"
	"github.com/Parthi-bun/mesh-vpn/internal/policy"
)

var (
	me, them = netip.MustParseAddr("10.90.0.1"), netip.MustParseAddr("10.90.0.2")
	peerKey  = noise.PublicKey{1}
)

const (
	syn    = tcpSYN
	ack    = tcpACK
	synAck = tcpSYN | tcpACK
)

// ip returns an IPv4 packet.
func ip(source, destination netip.Addr, protocol policy.Protocol, payload []byte) []byte {
	b := make([]byte, ipv4HeaderSize, ipv4HeaderSize+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(cap(b)))
	b[9] = byte(protocol)
	copy(b[12:], source.AsSlice())
	copy(b[16:], destination.AsSlice())
	return append(b, payload...)
}

func tcp(source, destination netip.Addr, from, to uint16, flags byte) []byte {
	b := make([]byte, tcpHeaderSize)
	binary.BigEndian.PutUint16(b, from)
	binary.BigEndian.PutUint16(b[2:], to)
	b[13] = flags
	return ip(source, destination, policy.TCP, b)
}

func udp(source, destination netip.Addr, from, to uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b, from)
	binary.BigEndian.PutUint16(b[2:], to)
	return ip(source, destination, policy.UDP, b)
}

func icmp(source, destination netip.Addr, kind byte, id uint16, payload []byte) []byte {
	b := make([]byte, icmpHeaderSize)
	b[0] = kind
	binary.BigEndian.PutUint16(b[4:], id)
	return ip(source, destination, policy.ICMP, append(b, payload...))
}

// fragment turns a packet into a piece of a larger one. The offset is in bytes.
func fragment(packet []byte, offset int) []byte {
	binary.BigEndian.PutUint16(packet[6:], uint16(offset/8)|0x2000)
	return packet
}

// tester is a filter with one peer.
type tester struct {
	*testing.T
	filter *Filter
}

// run tests a filter whose peer has some permissions.
func run(t *testing.T, test func(t tester), permissions ...policy.Permission) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		x := tester{t, New(me)}
		x.permit(permissions...)
		test(x)
	})
}

func (t tester) permit(permissions ...policy.Permission) {
	t.filter.SetPeers(map[noise.PublicKey]Peer{peerKey: {Address: them, Permissions: permissions}})
}

func (t tester) send(packet []byte) { t.filter.Outgoing(peerKey, packet, time.Now()) }

func (t tester) expectSent(want bool, what string, packet []byte) {
	t.Helper()
	if got := t.filter.Outgoing(peerKey, packet, time.Now()); got != want {
		t.Errorf("%s: sent %t, want %t", what, got, want)
	}
}

func (t tester) expect(want bool, what string, packet []byte) {
	t.Helper()
	if got := t.filter.Incoming(peerKey, packet, time.Now()); got != want {
		t.Errorf("%s: accepted %t, want %t", what, got, want)
	}
}

var (
	ssh  = policy.Permission{Protocol: policy.TCP, First: 22, Last: 22}
	dns  = policy.Permission{Protocol: policy.UDP, First: 53, Last: 53}
	ping = policy.Permission{Protocol: policy.ICMP}
)

func TestDeniedByDefault(t *testing.T) {
	run(t, func(t tester) {
		t.expect(false, "SYN", tcp(them, me, 1000, 22, syn))
		t.expect(false, "TCP data", tcp(them, me, 1000, 22, ack))
		t.expect(false, "SYN-ACK", tcp(them, me, 1000, 22, synAck))
		t.expect(false, "UDP", udp(them, me, 1000, 53))
		t.expect(false, "ping", icmp(them, me, icmpEchoRequest, 1, nil))
		t.expect(false, "ping reply", icmp(them, me, icmpEchoReply, 1, nil))
		t.expect(false, "another protocol", ip(them, me, 47, make([]byte, 20)))
		t.expect(false, "nonsense", []byte{1, 2, 3})
		if t.filter.Incoming(noise.PublicKey{2}, udp(them, me, 1000, 53), time.Now()) {
			t.Error("accepted a packet from an unknown peer")
		}
	})
}

func TestPermissions(t *testing.T) {
	run(t, func(t tester) {
		t.expect(true, "SSH", tcp(them, me, 1000, 22, syn))
		t.expect(true, "SSH data", tcp(them, me, 1000, 22, ack))
		t.expect(false, "other port", tcp(them, me, 1000, 23, syn))
		t.expect(false, "allowed port at the wrong end", tcp(them, me, 22, 1000, syn))
		t.expect(true, "DNS", udp(them, me, 1000, 53))
		t.expect(false, "SSH over UDP", udp(them, me, 1000, 22))
		t.expect(true, "ping", icmp(them, me, icmpEchoRequest, 1, nil))
		t.expect(false, "address behind this node", tcp(them, netip.MustParseAddr("192.168.1.1"), 1000, 22, syn))
	}, ssh, dns, ping)
}

func TestAnswers(t *testing.T) {
	run(t, func(t tester) {
		t.send(tcp(me, them, 4000, 443, syn))
		t.expect(true, "SYN-ACK", tcp(them, me, 443, 4000, synAck))
		t.expect(true, "TCP data", tcp(them, me, 443, 4000, ack))
		t.expect(false, "data from another port", tcp(them, me, 444, 4000, ack))
		t.expect(false, "data to another port", tcp(them, me, 443, 4001, ack))
		t.expect(false, "new connection between the same ports", tcp(them, me, 443, 4000, syn))
		t.expect(false, "same ports over UDP", udp(them, me, 443, 4000))

		t.send(udp(me, them, 4000, 53))
		t.expect(true, "UDP answer", udp(them, me, 53, 4000))
		t.send(icmp(me, them, icmpEchoRequest, 7, nil))
		t.expect(true, "ping reply", icmp(them, me, icmpEchoReply, 7, nil))
		t.expect(false, "reply to another ping", icmp(them, me, icmpEchoReply, 8, nil))
		t.expect(false, "ping with the same identifier", icmp(them, me, icmpEchoRequest, 7, nil))
		t.send(icmp(me, them, icmpTimestampRequest, 9, nil))
		t.expect(true, "answer to a question for the time", icmp(them, me, icmpTimestampReply, 9, nil))
		t.expect(false, "question for the time", icmp(them, me, icmpTimestampRequest, 9, nil))
	})
}

// TestReusedPorts has the peer open a connection between the same ports as an earlier one of
// this node.
func TestReusedPorts(t *testing.T) {
	run(t, func(t tester) {
		t.send(tcp(me, them, 22, 1000, syn))
		t.expect(true, "answer to our connection", tcp(them, me, 1000, 22, synAck))
		time.Sleep(10 * time.Minute)
		t.expect(true, "their connection", tcp(them, me, 1000, 22, syn))
		t.expectSent(true, "answer to their connection", tcp(me, them, 22, 1000, synAck))
		t.permit()
		t.expect(false, "their connection without permission", tcp(them, me, 1000, 22, ack))
		t.expectSent(false, "answer without permission", tcp(me, them, 22, 1000, ack))

		t.send(tcp(me, them, 22, 1000, syn))
		t.expect(false, "attempt to take over our connection", tcp(them, me, 1000, 22, syn))
		t.expect(true, "answer to our new connection", tcp(them, me, 1000, 22, synAck))
	}, ssh)
}

// TestSendingAfterWithdrawal checks that a peer also stops getting what it has asked for before
// its permission was withdrawn, while everything that this node has started carries on.
func TestSendingAfterWithdrawal(t *testing.T) {
	run(t, func(t tester) {
		t.expect(true, "request", udp(them, me, 1000, 53))
		t.expectSent(true, "stream", udp(me, them, 53, 1000))
		t.expectSent(true, "SSH", tcp(me, them, 22, 1000, ack))
		t.expectSent(true, "ping reply", icmp(me, them, icmpEchoReply, 1, nil))
		t.permit()
		t.expectSent(false, "stream without permission", udp(me, them, 53, 1000))
		t.expectSent(false, "SSH without permission", tcp(me, them, 22, 1000, ack))
		t.expectSent(false, "ping reply without permission", icmp(me, them, icmpEchoReply, 1, nil))

		t.expectSent(true, "request to the peer", udp(me, them, 4000, 53))
		t.expectSent(true, "connection to the peer", tcp(me, them, 4000, 443, syn))
		t.expectSent(true, "data for the peer", tcp(me, them, 4000, 443, ack))
		t.expectSent(true, "ping", icmp(me, them, icmpEchoRequest, 2, nil))
		t.expectSent(true, "error", icmp(me, them, icmpUnreachable, 0, udp(them, me, 1000, 53)))
		t.expectSent(true, "forwarded packet", tcp(netip.MustParseAddr("192.168.1.50"), them, 22, 1000, ack))
		if t.filter.Outgoing(noise.PublicKey{2}, udp(me, them, 4000, 53), time.Now()) {
			t.Error("sent a packet to an unknown peer")
		}
	}, ssh, dns, ping)
}

// TestMutualPing has both sides use the same identifier.
func TestMutualPing(t *testing.T) {
	run(t, func(t tester) {
		t.send(icmp(me, them, icmpEchoRequest, 7, nil))
		t.expect(true, "their ping", icmp(them, me, icmpEchoRequest, 7, nil))
		t.send(icmp(me, them, icmpEchoReply, 7, nil))
		t.permit()
		t.expect(true, "their reply", icmp(them, me, icmpEchoReply, 7, nil))
	}, ping)
}

// TestWithdrawnPermission changes the rules while connections are open. The answers that
// this node still sends must not keep one alive that is no longer allowed.
func TestWithdrawnPermission(t *testing.T) {
	run(t, func(t tester) {
		t.expect(true, "SSH", tcp(them, me, 1000, 22, syn))
		t.send(tcp(me, them, 22, 1000, synAck))
		t.expect(true, "DNS", udp(them, me, 1000, 53))
		t.send(udp(me, them, 53, 1000))
		t.send(tcp(me, them, 4000, 443, syn))

		t.permit(ssh)
		t.expect(true, "SSH after an unrelated change", tcp(them, me, 1000, 22, ack))
		t.send(udp(me, them, 53, 1000))
		t.expect(false, "DNS without permission", udp(them, me, 1000, 53))

		t.permit()
		t.send(tcp(me, them, 22, 1000, ack))
		t.expect(false, "SSH without permission", tcp(them, me, 1000, 22, ack))
		t.expect(true, "answer to our own connection", tcp(them, me, 443, 4000, ack))

		t.permit(ssh)
		t.expect(true, "SSH once it is allowed again", tcp(them, me, 1000, 22, ack))
	}, ssh, dns)
}

// TestStreamAfterWithdrawal keeps sending in a flow that the peer has started, for longer
// than a flow is remembered.
func TestStreamAfterWithdrawal(t *testing.T) {
	run(t, func(t tester) {
		t.expect(true, "request", udp(them, me, 1000, 53))
		t.permit()
		for range 5 {
			t.send(udp(me, them, 53, 1000))
			time.Sleep(otherTimeout / 2)
		}
		t.expect(false, "request without permission", udp(them, me, 1000, 53))
	}, dns)
}

// TestForwardedPackets has a computer behind this node send something to the peer.
func TestForwardedPackets(t *testing.T) {
	run(t, func(t tester) {
		t.send(udp(netip.MustParseAddr("192.168.1.50"), them, 53, 1000))
		t.expect(false, "answer to this node", udp(them, me, 1000, 53))
	})
}

func TestOtherProtocols(t *testing.T) {
	run(t, func(t tester) {
		for _, protocol := range []policy.Protocol{dccp, sctp, udpLite} {
			packet := func(source, destination netip.Addr, from, to uint16) []byte {
				return ip(source, destination, protocol, udp(source, destination, from, to)[ipv4HeaderSize:])
			}
			t.send(packet(me, them, 4000, 80))
			t.expect(true, "answer", packet(them, me, 80, 4000))
			t.expect(false, "packet to another port", packet(them, me, 80, 4001))
		}
		const gre = 47
		t.expect(false, "GRE", ip(them, me, gre, nil))
		t.send(ip(me, them, gre, nil))
		t.expect(true, "GRE in both directions", ip(them, me, gre, nil))
	})
}

// TestFlood has the peer start more flows than the filter can remember. If that pushed out
// one that is in use, it would look like ours as soon as this node sends the next answer,
// and stay open without permission.
func TestFlood(t *testing.T) {
	run(t, func(t tester) {
		t.expect(true, "first flow", udp(them, me, 1, 53))
		for port := range uint16(maxFlows + 10) {
			t.filter.Incoming(peerKey, udp(them, me, 1000+port, 53), time.Now())
		}
		t.expect(true, "flow that is in use", udp(them, me, 1, 53))
		t.expect(false, "one flow too many", udp(them, me, 1000+maxFlows, 53))
		if n := len(t.filter.peers[peerKey].theirs.entries); n != maxFlows {
			t.Errorf("%d flows are remembered, want %d", n, maxFlows)
		}

		t.permit()
		t.send(udp(me, them, 53, 1))
		t.expect(false, "first flow without permission", udp(them, me, 1, 53))

		t.permit(dns)
		time.Sleep(otherTimeout + time.Second)
		t.expect(true, "new flow after the flood", udp(them, me, 1000+maxFlows, 53))
	}, dns)
}

// TestManyFlows has this node start more flows than the filter can remember.
func TestManyFlows(t *testing.T) {
	run(t, func(t tester) {
		t.send(tcp(me, them, 4000, 443, syn))
		for port := range uint16(maxFlows + 1) {
			t.send(udp(me, them, port, 53))
		}
		t.expect(false, "answer in the oldest flow", udp(them, me, 53, 0))
		t.expect(true, "answer in the second", udp(them, me, 53, 1))
		t.expect(true, "answer in the newest", udp(them, me, 53, maxFlows))
		t.expect(true, "TCP connection that is even older", tcp(them, me, 443, 4000, ack))
	})
}

func TestIdleFlowsAreForgotten(t *testing.T) {
	run(t, func(t tester) {
		t.send(udp(me, them, 4000, 53))
		t.send(tcp(me, them, 4000, 443, syn))
		for range 5 {
			time.Sleep(otherTimeout - time.Second)
			t.expect(true, "UDP flow in use", udp(them, me, 53, 4000))
		}
		time.Sleep(otherTimeout + time.Second)
		t.expect(false, "idle UDP flow", udp(them, me, 53, 4000))
		t.expect(true, "quiet TCP connection", tcp(them, me, 443, 4000, ack))
		time.Sleep(tcpTimeout + time.Second)
		t.expect(false, "idle TCP connection", tcp(them, me, 443, 4000, ack))
		if p := t.filter.peers[peerKey]; len(p.ourTCP.entries)+len(p.ourOthers.entries) > 0 {
			t.Error("idle flows are still remembered")
		}
	})
}

// TestRestart sees connections whose beginning the filter has missed. Nothing shows who
// started them, so only a permission helps.
func TestRestart(t *testing.T) {
	run(t, func(t tester) {
		t.send(tcp(me, them, 4000, 443, ack))
		t.expect(false, "connection to the peer", tcp(them, me, 443, 4000, ack))
		t.send(tcp(me, them, 22, 1000, ack))
		t.expect(true, "connection that is permitted", tcp(them, me, 1000, 22, ack))
		t.permit()
		t.send(tcp(me, them, 22, 1000, ack))
		t.expect(false, "the same without permission", tcp(them, me, 1000, 22, ack))
	}, ssh)
}

func TestICMPErrors(t *testing.T) {
	run(t, func(t tester) {
		sent := udp(me, them, 4000, 53)
		t.expect(false, "error about nothing", icmp(them, me, icmpUnreachable, 0, sent))
		t.send(sent)
		t.expect(true, "error about a packet of ours", icmp(them, me, icmpUnreachable, 0, sent))
		t.expect(false, "error about another flow", icmp(them, me, icmpUnreachable, 0, udp(me, them, 4001, 53)))
		t.expect(false, "error about another destination", icmp(them, me, icmpUnreachable, 0, udp(me, me, 4000, 53)))
		t.expect(false, "error about a packet of others", icmp(them, me, icmpUnreachable, 0, udp(them, them, 4000, 53)))
		t.expect(false, "error without a cause", icmp(them, me, icmpUnreachable, 0, nil))
		t.expect(false, "redirect", icmp(them, me, 5, 0, sent))

		// Messages without an identifier must not pass for the answer to ping 0.
		t.send(icmp(me, them, icmpEchoRequest, 0, nil))
		t.expect(true, "answer to ping 0", icmp(them, me, icmpEchoReply, 0, nil))
		t.expect(false, "redirect during ping 0", icmp(them, me, 5, 0, sent))

		answer := tcp(me, them, 22, 1000, ack)
		t.expect(false, "error about a forbidden connection", icmp(them, me, icmpUnreachable, 0, answer))
		t.permit(ssh)
		t.expect(true, "error about a permitted connection", icmp(them, me, icmpUnreachable, 0, answer))
	})
}

func TestFragments(t *testing.T) {
	withID := func(id uint16, packet []byte) []byte {
		binary.BigEndian.PutUint16(packet[4:], id)
		return packet
	}
	run(t, func(t tester) {
		later := func(id uint16) []byte { return withID(id, fragment(udp(them, me, 0, 0), 1400)) }
		t.expect(false, "later fragment before the first", later(1))
		t.expect(true, "permitted first fragment", withID(1, fragment(udp(them, me, 1000, 53), 0)))
		t.expect(true, "later fragment", later(1))
		t.expect(true, "fragment after the UDP header", withID(1, fragment(udp(them, me, 0, 0), 8)))
		t.expect(false, "fragment of another protocol", withID(1, fragment(ip(them, me, sctp, nil), 1400)))
		t.expect(false, "forbidden first fragment", withID(2, fragment(udp(them, me, 1000, 54), 0)))
		t.expect(false, "the rest of it", later(2))
		t.expect(true, "whole packet", withID(3, udp(them, me, 1000, 53)))
		t.expect(false, "later fragment of a whole packet", later(3))
		time.Sleep(fragmentTimeout + time.Second)
		t.expect(false, "fragment that is far too late", later(1))
	}, dns)
	run(t, func(t tester) {
		t.expect(true, "first fragment of a connection", fragment(tcp(them, me, 1000, 22, ack), 0))
		t.expect(false, "fragment over the TCP header", fragment(tcp(them, me, 0, 0, syn), 8))
		t.expect(true, "fragment after the TCP header", fragment(tcp(them, me, 0, 0, syn), 24))
	}, ssh)
}

// FuzzIncoming looks for packets that crash the filter, or that get in without permission.
func FuzzIncoming(f *testing.F) {
	f.Add(tcp(them, me, 1000, 22, syn))
	f.Add(udp(them, me, 1000, 53))
	f.Add(icmp(them, me, icmpUnreachable, 0, udp(me, them, 1000, 53)))
	f.Fuzz(func(t *testing.T, data []byte) {
		filter := New(me)
		filter.SetPeers(map[noise.PublicKey]Peer{peerKey: {Address: them}})
		if filter.Incoming(peerKey, data, time.Now()) {
			t.Errorf("accepted % x", data)
		}
		filter.Outgoing(peerKey, data, time.Now())
	})
}
