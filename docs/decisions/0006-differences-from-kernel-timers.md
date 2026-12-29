# 6. Differences from the kernel's timers

**Decision:** Follow the whitepaper for everything that the peer can observe, and depart from the Linux implementation in three places where something simpler or more robust stays within it.

1. **Both nodes start a handshake at once.** The kernel keeps one handshake per peer, so an incoming initiation cancels its own, and both sides may have to wait for a retry. Here the two are separate and both can succeed. The keyring then keeps both sessions, and the one before them, so nothing in flight is lost.
2. **A retry that comes due too early.** Independent handshake attempts wait at least five seconds. The [two handshakes](0012-two-handshakes.md) within one protected exchange count as a single attempt. If a node has just answered its peer, the kernel skips its own retry and relies on later traffic to start another. Here the retry is postponed. Otherwise, if the answer was lost, a waiting packet could be stuck until the application sends something else.
3. **One keepalive is enough.** If more data arrives while a keepalive is due, the kernel sends a second one ten seconds after the first. The first already tells the peer that this node is alive, so the second is left out.

**Consequences**

- Interoperability isn't affected, which the lab confirms in both roles.
- Each difference has a unit test that fails without it.
