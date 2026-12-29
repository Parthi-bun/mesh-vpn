# What the proofs cover

The question is whether somebody who records today's packets and later learns **all the classical key material** can read the user traffic of two upgraded nodes. We assume that both nodes are honest, that the first WireGuard exchange authenticates them while it runs, and that the ephemeral ML-KEM secret remains private. Someone who can already impersonate a node during that first exchange is outside the claim.

## Reproducing the results

Run `formal/check.sh` from the repository root with [Tamarin 1.12.0](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0), [Maude 3.5.1](https://github.com/maude-lang/Maude/releases/tag/Maude3.5.1), `m4`, `shasum` and `curl` on the path. On Linux x86-64, `formal/ci.sh` downloads the two provers into a temporary directory and checks their SHA-256 digests before running them.

The script fetches the [WireGuard model by Kevin Milner and Jason Donenfeld](https://git.zx2c4.com/wireguard-tamarin/tree/wireguard.m4?id=a61c234daa9f948062e8a1b473c6a1be05f538d0). For an offline run, pass a saved copy as `formal/check.sh path/to/wireguard.m4`. Both paths check the same digest. See [WireGuard's formal verification page](https://www.wireguard.com/formal-verification/) for the original publication and reproduction instructions.

Every lemma must be verified, including the ones that show that each protocol can actually finish. An incomplete proof or a warning fails the check. So does a [broken version](#broken-versions) of the mesh model that Tamarin can no longer attack.

## Three checks

1. **WireGuard.** We run the published theory with all eight original lemmas. [Five additional lemmas](mesh-lemmas.inc) use its existing rules for key disclosure. The first exchange authenticates the peers while both static keys remain secret, even with a public preshared key. For the second exchange, a secret preshared key suffices for agreement and secrecy even if the classical keys are disclosed. A trace confirms that all four classical private keys can be disclosed after a completed exchange. A separate forward secrecy lemma allows later disclosure of the static keys and preshared key while keeping ephemeral keys private.
2. **The exchange inside the tunnel.** [mesh.spthy](mesh.spthy) treats the first tunnel as authenticated. It gives the observer its plaintext, including the ML-KEM public key and ciphertext, and the classical inputs to the second handshake. It models encapsulation as a fresh secret encrypted to a one-use key. Both nodes derive the preshared key from that secret, the first transcript and the two ordered identities. The second handshake is represented by its key confirmations. The checks cover matching keys and peers, secrecy of session keys and recorded packets, and successful completion twice with fresh keys.
3. **Who belongs.** In [membership.spthy](membership.spthy) the coordinator controls message delivery. Accepting a node requires both an administrator's invitation and a matching claim signed with the invite key. The coordinator cannot turn a signed post-quantum claim into a legacy one. The model assumes nodes know the correct administrator key and the one-use join key reaches its intended recipient privately.

These are separate symbolic proofs. Treating the first tunnel as authenticated and giving WireGuard the derived preshared key are the connections we make between the models by hand. Tamarin does not check that composition, the Go code, the strength of the primitives, memory erasure, retransmissions, key overlap or progress under packet loss. It models the exposure of classical secrets, not the computation that obtains them. The signed-claim proof says nothing about withheld updates, revocation freshness or leaked join keys.

## Broken versions

A proof says little if its lemmas wouldn't notice a mistake. `check.sh` therefore also runs four deliberately broken versions of [mesh.spthy](mesh.spthy). A flag switches each one on, for example `tamarin-prover -D=EarlyTraffic mesh.spthy`.

| Flag | Mistake | What Tamarin finds |
|---|---|---|
| `EarlyTraffic` | The initiator sends user packets through the first session, which only X25519 protects. | An attack on `recorded_traffic_secrecy` |
| `CiphertextKey` | Both nodes derive the preshared key from the ML-KEM ciphertext instead of the secret inside it. | An attack on `psk_secrecy` |
| `KeylessHandshake` | The responder accepts a second handshake that doesn't use the exchanged key. | An attack on `session_key_secrecy` |
| `NoIdentities` | The preshared key doesn't depend on the two identities. | No attack. All nine lemmas hold. |

The Go tests look for the same three mistakes in the implementation: the [device tests](../internal/device/upgrade_test.go) for user traffic outside the second session, and the [key exchange tests](../internal/pq/exchange_test.go) for a key that doesn't come from the ML-KEM secret. The last version shows a limit of the model. The first session already binds the exchange to both members, and its transcript depends on both static keys. The identities in the key derivation are a second, explicit binding that the model can't distinguish from none. The check keeps this documented result true.

## Related work

[Rosenpass](https://rosenpass.eu/about/) supplies WireGuard with keys from a separate protocol. [Post-quantum WireGuard](https://eprint.iacr.org/2020/379) and [Lafourcade et al.](https://www.usenix.org/conference/usenixsecurity25/presentation/lafourcade) study changes to the key exchange itself. Here the WireGuard handshake is unchanged. A first session carries the ephemeral ML-KEM exchange, and only the second session carries user packets. The latter paper describes a related in-tunnel approach in its discussion of NordLynx.
