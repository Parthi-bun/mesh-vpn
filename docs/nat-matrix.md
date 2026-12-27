# Which nodes can connect directly?

This is a prediction, written before the project has any code to get through a NAT. Later, the lab will try every pair for real, and the results will be published next to it. A difference means that either the code or this reasoning is wrong.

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

## What this leaves out

- Port-restricted with symmetric can succeed by trying hundreds of ports at once, relying on the birthday paradox. That looks like a port scan to a firewall and takes seconds, so the relay is the better answer.
- Some routers offer to open a port on request (UPnP, NAT-PMP, PCP). Any node with that is as good as full cone.
- Nothing here says how common each kind is. That needs real networks.
