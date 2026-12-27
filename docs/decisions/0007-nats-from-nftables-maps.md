# 7. Simulated NATs from nftables maps

**Decision:** The lab builds its routers from Linux network namespaces and `nftables`. The kernel picks a random external port for the first packet. A map records it, and later packets from the same internal port look it up. A second map leads back from the external port, and a set holds the addresses that it has sent to. Which of the three are used decides what kind of NAT it is.

**Considered**

- *Only `masquerade`.* It looks like a NAT that uses one port for all destinations, because it keeps the internal port when it can. It stops doing so as soon as two hosts use the same port. It also hides mistakes: software that assumes that its port stays the same would pass every test.
- *A NAT written in Go.* Full control, but then the NAT and the code that gets through it would share an author and any misunderstanding. Most home routers run the Linux code that the lab uses.
- *Choosing the random port in `nftables` before the first packet.* This would leave no gap between choosing and recording. Version 1.0.9, the one in Ubuntu 24.04, refuses to store a random number as a port.

**Consequences**

- If the first two packets from a port leave at the same moment on different cores, they could get different external ports. The gap is a few microseconds, and a client that waits for its first answer never meets it.
- The router must drop unsolicited packets silently. If it answered them, the kernel would track that exchange, and a host inside that contacts the same sender afterwards would get another external port. Hole punching would then fail for a reason that is hard to find. A test covers this.
- Incoming packets keep only their own flow alive, not the mapping. RFC 4787 allows routers to do either, so nodes have to send something to keep a mapping.
- Only IPv4 is simulated. IPv6 networks usually filter without translating.
- Three independent checks have to agree on every kind of NAT: plain packets compared with the definitions, `natprobe`, and the checker of the [Pion](https://github.com/pion/stun) project.
