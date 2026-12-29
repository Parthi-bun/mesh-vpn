# 14. Starting over after a move

**Decision:** When a computer gets into another network or wakes up, its node gives up everything that depended on the old network, at once. It tells its peers, and doesn't wait until something times out.

**What happens, in this order**

1. The kernel reports that interfaces, addresses or routes have changed, or on Linux the rules that choose between tables of routes. The node then looks at the address from which packets leave for the internet. If it is a different one, the computer has moved.
2. No path can be relied on any more. Packets still take the direct one, which may have survived, but also the relay.
3. Unanswered handshakes start over, because the answer would go to the old network. They wait for 40 ms first: networks often change several times in a moment, and a peer ignores a handshake that comes less than 20 ms after another one. Sessions can be used from everywhere, so they stay. But if the computer was asleep, those that are too old by now are deleted.
4. The node opens new connections to the server and the relay, and asks for its external address again. If there is no answer, it repeats the question after a second, and then less and less often.
5. Once the relay is there, the peers get the new list of addresses. It contains a number that grows with every move. So they know that the path they are using leads to the old network, and send their packets through the relay as well. They believe in one move per second at most, so that a hostile member can't keep them busy with this.
6. Both sides ping each other's addresses, as they did at the beginning, until a direct path works.

**Considered**

- *Waiting for the lack of answers.* That is still what happens if nobody reports the move, for example when a home router restarts. But it takes 2.5 seconds until packets also go through the relay, and longer until a dead connection to the relay is noticed.
- *Any change of an address counts as a move.* Other programs add interfaces all the time, for containers and virtual machines, and IPv6 addresses change regularly to protect their owner's privacy. Every connection would pause for nothing.
- *Understanding the reports.* Linux and macOS have different formats for them, with many details. It takes a tenth of a millisecond to look at the result instead, which is the same on both.
- *A message that says "I have moved".* It could get lost, or arrive late and be about an earlier move. Every ping and every list of addresses now contains the number of the network, and a peer compares it with the highest one that it has seen.
- *Asking peers to use both networks for a while.* When a laptop leaves the house, its Wi-Fi is often gone before the hotspot is there, so there is nothing to use both of.

**Sleep**

Go's clock stands still while a computer sleeps, on Linux as well as on macOS, and so do all timers. But both systems have a second clock that goes on. The node compares the two every second. After a sleep of more than five seconds, it starts over as if it had moved, even if the network is still the same: NATs and peers have forgotten it by then. Sessions count the sleep as a part of their age.

After more than three minutes, the session is too old, and the first packet needs a handshake. The laptop often finds its peer before it is connected to the relay again. So the peer doesn't leave the answer to the relay alone. It also sends it to where it has last heard from the laptop, although it can't know yet whether this works.

If a virtual machine is paused, both of its clocks stand still. That only gets noticed by the lack of answers.

**Consequences**

- In the lab, a TCP connection pauses for about 0.25 seconds when one side moves, and in 1200 moves it was never more than 0.42. If the old path is dead, 0.2 seconds are the minimum with this design: three round trips of 40 ms until the relay is connected (TCP, TLS and the request), and one of 80 ms through the relay to the peer.
- If the first packet to the server gets lost after the move, the pause is longer than a second, because TCP waits that long before it repeats it.
- A real computer needs additional time to join a Wi-Fi network and to get an address there. Until then, nobody can do anything.
- After a sleep, only what the laptop sends goes on at once. If the other side was sending as well, its TCP has repeated that less and less often, and may wait for up to two minutes until it tries again. A VPN can't change that.
- If the computer gets the same address in the other network within ten milliseconds, nobody notices the move. Then it takes a few seconds, as before.
- The way to the internet is what counts. In a network that has no such way, but leads to the server, a move is noticed late.
- The number is based on the time, so that it also grows when a node restarts. A peer can therefore tell when a computer has moved, which its new address would reveal anyway.
- Pings have a new format. Nodes with an earlier version ignore them, and can only be reached through the relay until they are updated.
- Moves are tested in the lab, with real packets in simulated networks, and on a Mac. For sleep, CI suspends a virtual laptop and wakes it up again. The simulated clock wasn't enough: it had never shown that the first handshake often got lost, and that the next one came five seconds later. After 200 seconds of sleep, the next line that the virtual laptop writes to another member now arrives within 0.23 to 0.27 seconds ([12 attempts](https://github.com/Parthi-bun/mesh-vpn/actions/runs/52616649595)).
