# Which nodes can connect directly?

The prediction below was written before the project had any code to get through a NAT. Since then, the lab has tried every pair for real, and the [results](#results) match it in all 28 cases. CI repeats the measurement for every change. If the results ever differ, then the code, this reasoning or one of the assumptions below is wrong.

## The seven kinds of access

A NAT has two independent properties ([RFC 4787](https://www.rfc-editor.org/rfc/rfc4787)):

- **Mapping** decides which external port a node gets: one for everything, or a new one for each destination.
- **Filtering** decides who may send to that port: anyone, or only those that the node has already sent to.

| Access | External port | Accepts packets from |
|---|---|---|
| Public | No NAT | Anyone |
| Full cone | One for everything | Anyone |
| Address-restricted | One for everything | Addresses it has sent to, from any port |
| Port-restricted | One for everything | Addresses and ports it has sent to |
| Carrier-grade | One for everything | Addresses and ports it has sent to (port-restricted, twice in a row) |
| Symmetric | A new one per destination | Addresses and ports it has sent to |
| UDP blocked | None | Nobody: only TCP to port 443 gets out |

## Assumptions

- Each node sits behind a NAT of its own. Two nodes that share one are a separate case.
- A node learns its external address and port by asking a public server, from the same socket that the tunnel uses.
- Both nodes learn each other's external address through the relay, then send to it at the same time and repeat until something arrives.
- They do so while the mappings are fresh. A NAT forgets a mapping after a while without packets, in the lab after 30 seconds, and the address that the other node was told then leads nowhere.
- Each NAT has one public address. Large providers have several, and some use a different one for each destination.
- A symmetric NAT picks each port at random. Many real ones count upwards instead, which makes the next port easy to guess.
- Neither node guesses port numbers or asks its router to open one.

## Reasoning

A packet gets through if it is sent to the right port and the filter there accepts its sender. A node opens its own filter by sending: the packet itself may be lost, but the answer is then allowed in.

1. **A side without UDP can't take part.** All 7 pairs that include one use the relay.
2. **If neither side is symmetric, both know the other's real address and port.** Both send, which opens both filters, and the next packets arrive. All 15 such pairs connect directly.
3. **If one side is symmetric, the other knows its address but not its port.** The port that the public server saw was only for that server. So the symmetric side has to reach the other one first, from a port that nobody could predict:
   - Public and full cone accept anyone. **Direct.**
   - Address-restricted only compares the address, which it did send to. **Direct.**
   - Port-restricted and carrier-grade also compare the port, and expect the wrong one. **Relay.**
4. **If both sides are symmetric, neither knows where to send. Relay.**

After the first packet arrives, its sender's real address is known, and the answer goes there.

## Prediction

| | Public | Full cone | Address-restricted | Port-restricted | Carrier-grade | Symmetric | UDP blocked |
|---|---|---|---|---|---|---|---|
| **Public** | direct | direct | direct | direct | direct | direct | relay |
| **Full cone** | | direct | direct | direct | direct | direct | relay |
| **Address-restricted** | | | direct | direct | direct | direct | relay |
| **Port-restricted** | | | | direct | direct | relay | relay |
| **Carrier-grade** | | | | | direct | relay | relay |
| **Symmetric** | | | | | | relay | relay |
| **UDP blocked** | | | | | | | relay |

Of 28 pairs, 18 connect directly and 10 use the relay.

## Results

Each pair of kinds was connected 20 times, always with new nodes and routers. Every attempt had the predicted outcome, and the nodes sent each other 35 pings while they were searching, none of which got lost. The test doesn't just believe the nodes about their paths: the last pings have to take as long as a packet needs on that path.

A packet takes 10 ms between any computer and the internet, so a round trip takes 40 ms on a direct path and 80 ms through the relay. "First answer" is the time until the first ping was answered, including both WireGuard handshakes and the ML-KEM exchange. Both nodes must report an active protected session. "Direct path" is the time from the beginning of the search until packets took it. Both include the work of 15 programs that ran on the same virtual machine for each attempt, with Go's race detector turned on.

| Pair | Direct | First answer: median | 95% | Direct path: median | 95% |
|---|---|---|---|---|---|
| Public, Public | 20 of 20 | 338 ms | 422 ms | 128 ms | 141 ms |
| Public, Full cone | 20 of 20 | 343 ms | 403 ms | 125 ms | 137 ms |
| Public, Address-restricted | 20 of 20 | 355 ms | 471 ms | 125 ms | 146 ms |
| Public, Port-restricted | 20 of 20 | 359 ms | 449 ms | 125 ms | 138 ms |
| Public, Carrier-grade | 20 of 20 | 371 ms | 445 ms | 125 ms | 138 ms |
| Public, Symmetric | 20 of 20 | 358 ms | 462 ms | 128 ms | 149 ms |
| Public, UDP blocked | 0 of 20 | 502 ms | 619 ms | – | – |
| Full cone, Full cone | 20 of 20 | 320 ms | 389 ms | 106 ms | 117 ms |
| Full cone, Address-restricted | 20 of 20 | 353 ms | 475 ms | 106 ms | 115 ms |
| Full cone, Port-restricted | 20 of 20 | 337 ms | 448 ms | 104 ms | 123 ms |
| Full cone, Carrier-grade | 20 of 20 | 338 ms | 523 ms | 106 ms | 122 ms |
| Full cone, Symmetric | 20 of 20 | 341 ms | 499 ms | 104 ms | 124 ms |
| Full cone, UDP blocked | 0 of 20 | 479 ms | 571 ms | – | – |
| Address-restricted, Address-restricted | 20 of 20 | 342 ms | 536 ms | 126 ms | 145 ms |
| Address-restricted, Port-restricted | 20 of 20 | 344 ms | 476 ms | 125 ms | 144 ms |
| Address-restricted, Carrier-grade | 20 of 20 | 368 ms | 533 ms | 129 ms | 149 ms |
| Address-restricted, Symmetric | 20 of 20 | 401 ms | 621 ms | 223 ms | 278 ms |
| Address-restricted, UDP blocked | 0 of 20 | 487 ms | 655 ms | – | – |
| Port-restricted, Port-restricted | 20 of 20 | 332 ms | 477 ms | 127 ms | 141 ms |
| Port-restricted, Carrier-grade | 20 of 20 | 350 ms | 462 ms | 127 ms | 140 ms |
| Port-restricted, Symmetric | 0 of 20 | 448 ms | 609 ms | – | – |
| Port-restricted, UDP blocked | 0 of 20 | 475 ms | 598 ms | – | – |
| Carrier-grade, Carrier-grade | 20 of 20 | 350 ms | 511 ms | 128 ms | 146 ms |
| Carrier-grade, Symmetric | 0 of 20 | 456 ms | 632 ms | – | – |
| Carrier-grade, UDP blocked | 0 of 20 | 474 ms | 609 ms | – | – |
| Symmetric, Symmetric | 0 of 20 | 447 ms | 622 ms | – | – |
| Symmetric, UDP blocked | 0 of 20 | 467 ms | 557 ms | – | – |
| UDP blocked, UDP blocked | 0 of 20 | 456 ms | 561 ms | – | – |

- Through the relay alone the first answer needs at least four round trips, one for each WireGuard handshake, one for ML-KEM and one for the ping. With 80 ms per round trip and a 20 ms pause before the second initiation, that gives a lower bound of 340 ms. If a direct path is found in time, later packets can already take it.
- The [previous measurements](https://github.com/Parthi-bun/mesh-vpn/blob/8ca9b2cd6d2fa40980b9a491fe8eeebc5b285833/docs/nat-matrix.md#results) used ordinary WireGuard sessions. The direct and relayed pairings stayed the same.
- Most direct paths take 120 ms: one round trip through the relay, in which both sides learn the other's addresses, and a direct one, in which the ping is answered.
- If the side that starts is behind a full cone, it takes 100 ms. The other side's first ping gets in, and arrives before its list does. With a public address it would be the same, but this lab delays the search for a neighbour's hardware address (ARP) as well. With that address known in advance, it took 100 ms too.
- Address-restricted with symmetric takes longer. The symmetric side's port is unknown, so only its own pings can get through, and the first one arrives before the other side has opened its filter. It takes another one.

## What this leaves out

- Port-restricted with symmetric can succeed if one side opens hundreds of sockets and the other tries hundreds of ports, relying on the birthday paradox. That looks like a port scan to a firewall and takes seconds, so the relay is the better answer.
- Some routers offer to open a port on request (UPnP, NAT-PMP, PCP). A node with that is as good as full cone, unless there is a second NAT behind the router, as with carrier-grade.
- Two nodes behind one NAT can use their private addresses. Behind one carrier-grade NAT they can't, because each has a home router of its own. They depend on whether the provider's NAT sends packets for its own public address back inside, which is called hairpinning. Tests cover all three cases: with a shared router and with hairpinning, the nodes connect directly, and without it, they use the relay.
- Nothing here says how common each kind is. That needs real networks.
