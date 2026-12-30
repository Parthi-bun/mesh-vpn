package filter

import (
	"encoding/binary"
	"net/netip"

	"github.com/Parthi-bun/mesh-vpn/internal/policy"
)

// Protocols that no rule can name, but that have ports in the same place as UDP.
const (
	dccp    policy.Protocol = 33
	sctp    policy.Protocol = 132
	udpLite policy.Protocol = 136
)

const (
	ipv4HeaderSize = 20
	tcpHeaderSize  = 20
	icmpHeaderSize = 8
	portsSize      = 4

	// The IPv4 field that describes a fragment.
	moreFragments      = 0x2000
	fragmentOffsetMask = 0x1fff

	tcpSYN = 0x02
	tcpACK = 0x10

	icmpEchoReply        = 0
	icmpUnreachable      = 3
	icmpEchoRequest      = 8
	icmpTimeExceeded     = 11
	icmpBadParameter     = 12
	icmpTimestampRequest = 13
	icmpTimestampReply   = 14
)

// packet is what the filter needs to know about an IPv4 packet. Members of a mesh have no
// other addresses.
type packet struct {
	source, destination netip.Addr
	protocol            policy.Protocol
	id                  uint16 // The same for all fragments of a packet.
	firstFragment       bool
	// laterFragment is a piece of a larger packet, without the header of the protocol
	// inside. Nothing below is set for it.
	laterFragment               bool
	sourcePort, destinationPort uint16 // For protocols that have ports.
	tcpFlags                    byte
	icmpType                    byte
	icmpID                      uint16
	payload                     []byte // Whatever follows the IP header.
}

// parse reads a packet, or the start of one if it comes out of an ICMP error. It returns
// false if the packet is malformed or lacks something that the filter depends on.
func parse(data []byte) (packet, bool) {
	if len(data) < ipv4HeaderSize || data[0]>>4 != 4 {
		return packet{}, false
	}
	headerSize := int(data[0]&0x0f) * 4
	if headerSize < ipv4HeaderSize || headerSize > len(data) {
		return packet{}, false
	}
	p := packet{
		source:      netip.AddrFrom4([4]byte(data[12:16])),
		destination: netip.AddrFrom4([4]byte(data[16:20])),
		protocol:    policy.Protocol(data[9]),
		id:          binary.BigEndian.Uint16(data[4:]),
		payload:     data[headerSize:],
	}
	fragment := binary.BigEndian.Uint16(data[6:])
	p.firstFragment = fragment&fragmentOffsetMask == 0 && fragment&moreFragments != 0
	if offset := int(fragment&fragmentOffsetMask) * 8; offset > 0 {
		p.laterFragment = true
		// One that overlaps the TCP header could replace flags that have been checked.
		return p, p.protocol != policy.TCP || offset >= tcpHeaderSize
	}
	switch p.protocol {
	case policy.TCP, policy.UDP, dccp, sctp, udpLite:
		if len(p.payload) < portsSize {
			return packet{}, false
		}
		p.sourcePort = binary.BigEndian.Uint16(p.payload)
		p.destinationPort = binary.BigEndian.Uint16(p.payload[2:])
		if p.protocol == policy.TCP && len(p.payload) >= tcpHeaderSize {
			p.tcpFlags = p.payload[13]
		}
	case policy.ICMP:
		if len(p.payload) < icmpHeaderSize {
			return packet{}, false
		}
		p.icmpType = p.payload[0]
		if p.starts() || p.canAnswer() {
			p.icmpID = binary.BigEndian.Uint16(p.payload[4:])
		}
	}
	return p, true
}

// sentFlow returns the flow of a packet that this node sends.
func (p packet) sentFlow() flow {
	if p.protocol == policy.ICMP {
		return flow{protocol: policy.ICMP, local: p.icmpID}
	}
	return flow{p.protocol, p.sourcePort, p.destinationPort}
}

// receivedFlow returns the flow of a packet that arrives.
func (p packet) receivedFlow() flow {
	if p.protocol == policy.ICMP {
		return flow{protocol: policy.ICMP, local: p.icmpID}
	}
	return flow{p.protocol, p.destinationPort, p.sourcePort}
}

// fragments stands for all fragments of the same packet.
func (p packet) fragments() flow { return flow{protocol: p.protocol, local: p.id} }

// showsStart reports whether the packet's protocol marks the start of a flow. For all
// others, whoever sends first has started it.
func (p packet) showsStart() bool { return p.protocol == policy.TCP || p.protocol == policy.ICMP }

// starts reports whether the packet is marked as the start of a flow.
func (p packet) starts() bool {
	switch p.protocol {
	case policy.TCP:
		return p.tcpFlags&(tcpSYN|tcpACK) == tcpSYN
	case policy.ICMP:
		return p.icmpType == icmpEchoRequest || p.icmpType == icmpTimestampRequest
	}
	return false
}

// canAnswer reports whether the packet can belong to a flow that its receiver has started.
func (p packet) canAnswer() bool {
	if p.protocol == policy.ICMP {
		return p.icmpType == icmpEchoReply || p.icmpType == icmpTimestampReply
	}
	return !p.starts()
}

func (p packet) isError() bool {
	return p.protocol == policy.ICMP &&
		(p.icmpType == icmpUnreachable || p.icmpType == icmpTimeExceeded || p.icmpType == icmpBadParameter)
}

// cause returns the start of the packet that an ICMP error is about.
func (p packet) cause() []byte { return p.payload[icmpHeaderSize:] }
