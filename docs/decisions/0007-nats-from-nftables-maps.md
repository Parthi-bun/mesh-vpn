# 7. Simulated NATs from nftables maps

**Decision:** The lab builds its routers from Linux network namespaces and `nftables`. The kernel picks a random external port for the first packet. A map records it, and later packets from the same internal port look it up. A second map leads back from the external port, and a set holds the addresses that it has sent to. Which of the three are used decides what kind of NAT it is.

**Considered**

- *Only `masquerade`.* It looks like a NAT that uses one port for all destinations, because it keeps the internal port when it can. It stops doing so as soon as two hosts use the same port. It also hides mistakes: software that assumes that its port stays the same would pass every test.
- *A NAT written in Go.* Full control, but then the NAT and the code that gets through it would share an author and any misunderstanding. Most home routers run the Linux code that the lab uses.
- *Choosing the random port in `nftables` before the first packet.* This would leave no gap between choosing and recording. Version 1.0.9, the one in Ubuntu 24.04, refuses to store a random number as a port.

**Consequences**

- The kernel tracks flows and the maps track ports, and the two have to agree. Four rules see to that, each with a test that fails without it:
  - Packets in either direction refresh the maps, just as they refresh the kernel's record. Otherwise a port that is only received on would expire in the maps, and the next flow would get a second port while the first is still in use.
  - The kernel may pick a port that is in use with another destination. The router drops that packet, and the next attempt gets a new port.
  - If the first packets from a port leave at the same moment on different cores, only one may choose the external port. The others are dropped.
  - If an incoming packet crosses an outgoing one between the same two endpoints, the kernel changes its sender's port to tell the two flows apart. The router drops that packet. Without this rule, about 1 in 250 such crossings showed a wrong sender, and hole punching consists of them.
- So a first packet is lost now and then, and the next has to wait up to 100 milliseconds. UDP software has to cope with that anyway.
- The router must drop unsolicited packets silently. If it answered them, the kernel would track that exchange, and a host inside that contacts the same sender afterwards would get another external port, or lose its packets. Hole punching would then fail for a reason that is hard to find. A test covers this too.
- One gap is left on purpose. A symmetric NAT can give two ports to simultaneous first packets for the same destination, as a real Linux router can. Go sends one packet at a time from each socket, so nodes never cause it.
- RFC 4787 allows routers to ignore incoming packets when they decide whether a mapping is still in use. Some real ones do, so nodes should send something from time to time, even though the lab doesn't force them to.
- The routers don't support hairpinning: a host can't reach another one behind the same router through its external address. RFC 4787 asks for it, but not every real router complies. Before two nodes behind one carrier-grade NAT can be measured, the lab needs it as an option.
- Only IPv4 is simulated. IPv6 networks usually filter without translating.
- Three checks have to agree on every kind of NAT: plain packets compared with the definitions, `natprobe`, and the checker of the [Pion](https://github.com/pion/stun) project. The last two share a method, RFC 5780, but no code. Only the first covers everything: the others don't test an answer from the same port at a different address, and Pion's can't tell a public address from full cone.
