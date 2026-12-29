# 12. Two handshakes for a mesh tunnel

**Decision.** Two members that signed up for ML-KEM use a first WireGuard session to agree on a fresh preshared key and a second one to carry IP packets. Every refresh does both again.

The aim is to protect user traffic recorded today if the classical exchanges become readable later. A node still authenticates its peer with X25519 during the first handshake. Someone who can already impersonate a peer at that point is outside this protection. Membership signatures are also classical. The protection doesn't cover the relay's metadata or the [path probes](0011-relay-first.md).

## What travels between two members

1. The sender queues application packets and starts an ordinary WireGuard handshake without a preshared key. The resulting keys belong to a control session. It never enters the keyring that carries IP.
2. The initiator generates an ephemeral ML-KEM-768 key pair with Go's [crypto/mlkem](https://pkg.go.dev/crypto/mlkem). It reserves a fresh random WireGuard sender index and sends the index and encapsulation key through that session.
3. The responder encapsulates a secret and returns the ciphertext with the same index. The initiator decapsulates it. Both derive 32 bytes with HKDF-SHA256. The secret is the input key material, the final Noise transcript hash of the first handshake is the salt, and the context is the ASCII string `meshvpn WireGuard PSK ML-KEM-768 v1` followed by the two 32-byte static public keys, initiator first.
4. The initiator uses the reserved index and the resulting preshared key for another ordinary WireGuard handshake. The responder uses the index to select the candidate key. Only the authenticated response lets the initiator send IP. Only authenticated transport under the resulting keys lets the responder promote that session. The first transport can be an empty keepalive.
5. Normal WireGuard rekeying repeats this procedure, usually after 120 seconds of use. Idle tunnels can expire. No ML-KEM keys, exchanged preshared keys or session keys are saved.

Each control message starts with 16 bytes. Bytes 0–3 are `f0 50 51 01` for the offer or `f0 50 51 02` for the answer. Bytes 4–7 are the little-endian index and bytes 8–15 are zero. The body is the 1184-byte encapsulation key or the 1088-byte ciphertext. Both fit without padding. The larger one occupies exactly 1280 bytes with WireGuard, UDP and IPv6 headers. The path has to carry that size even if the TUN MTU is smaller.

## What happens on loss

A peer can have one unfinished exchange in each direction. The responder keeps its candidate for at most ten seconds and consumes it on the next fresh initiation. A different index starts over. Knowing an index never suffices to confirm a session.

The two handshakes are one attempt. The second starts 20 ms after the authenticated answer to clear the timestamp granularity and the minimum interval on a fast link. Independent attempts still wait [five seconds plus jitter](0006-differences-from-kernel-timers.md). A lost message, a restart or a disagreement about the key leads to a fresh first handshake. No timeout authorizes classical user traffic between upgraded members.

Old and new **transport keys** overlap in the existing keyring. The responder can still send with its old protected session while waiting for confirmation. Both ends can decrypt packets still in flight under earlier protected sessions until normal expiry. This avoids keeping a long-lived pair of interchangeable preshared keys. If all protected sessions expire during an outage, IP traffic waits for a new one.

## Alternatives and costs

- Putting ML-KEM in the initiation would change the [WireGuard wire format](https://www.wireguard.com/protocol/) and exceed the minimum IPv6 MTU. This design costs two more round trips at setup and an extra handshake on each refresh.
- [Mullvad](https://mullvad.net/en/help/quantum-resistant-tunnels-with-wireguard) and NordVPN, as described by [Lafourcade et al.](https://www.usenix.org/conference/usenixsecurity25/presentation/lafourcade), already turn a post-quantum key exchange into WireGuard's preshared key, for connections between their apps and their own servers. Here two members of a mesh do it with each other, over whichever direct or relayed path they use. Each member signs its support when it joins, so a server can't hide it.
- [Rosenpass](https://rosenpass.eu/) supplies a preshared key through a separate protocol. An in-tunnel exchange can use the same NAT traversal and relay paths as the packets it protects. [Other designs and the scope of the proofs](../../formal/README.md) are documented alongside the models.
- Negotiating support over the network would make silence ambiguous. Instead, each node signs its capability when joining. An existing enrollment keeps its old mode until replaced. Standalone WireGuard configurations keep their usual semantics.

The [formal checks](../../formal/README.md) concern symbolic models. They do not establish the correctness of this implementation. The [device tests](../../internal/device/upgrade_test.go) and [Linux lab](../../lab/refresh_test.go) check packet delivery, loss and refresh separately.
