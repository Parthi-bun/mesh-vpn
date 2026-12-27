# 2. Real implementations as the reference

**Decision:** Correctness means exchanging traffic with the Linux kernel's WireGuard and with `wireguard-go`. The lab runs `meshd` against both in network namespaces, in each role, and CI repeats that on every change.

**Considered**

- *Testing `meshd` only against itself.* Both sides would share the same misunderstanding of the specification, and the test would pass.
- *Recorded test vectors.* They check the handshake but not timing, rekeying or roaming.
- *Mocking the network everywhere.* Used for the unit tests, where it is the only practical way to test rare events. It can't show that the assumptions behind the mock are right.

**Consequences**

- The lab finds what unit tests can't. Swapping the two transport keys, changing the byte order of the nonce or misspelling a hash label passes every unit test, because both ends make the same mistake. The lab fails each time.
- The lab needs root and Linux. On macOS it runs in a virtual machine.
- One test has to wait for a real two-minute rekey, because the kernel's clock can't be sped up.
