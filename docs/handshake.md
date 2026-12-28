# The WireGuard messages, field by field

Run `lab/stock.sh` to see these on a real wire. All integers are little-endian, except for those inside the timestamp. "Sealed" means encrypted and authenticated with ChaCha20-Poly1305, which adds a 16-byte tag. Only the cookie uses XChaCha20-Poly1305 instead, whose nonce is long enough to be random.

## 1. Handshake initiation (148 bytes)

| Offset | Size | Field | Purpose |
|---|---|---|---|
| 0 | 1 + 3 | Type 1, reserved zeros | Identifies the message. Reading all four bytes as one integer checks both at once. |
| 4 | 4 | Sender index | A random number the initiator picked. The other side puts it in replies, so sessions are found without relying on IP addresses. |
| 8 | 32 | Ephemeral public key | Fresh for every handshake. Gives forward secrecy. |
| 40 | 48 | Static public key, sealed | Says who is calling, readable only by the responder. |
| 88 | 28 | Timestamp, sealed | Must be newer than the last one seen, so an old initiation can't be replayed. |
| 116 | 16 | mac1 | Proves that the sender knows the responder's public key. Without it the responder stays silent, so a port scan finds nothing. |
| 132 | 16 | mac2 | Zero, unless the responder recently asked for proof of address with a cookie reply. |

## 2. Handshake response (92 bytes)

| Offset | Size | Field | Purpose |
|---|---|---|---|
| 0 | 1 + 3 | Type 2, reserved zeros | |
| 4 | 4 | Sender index | Chosen by the responder. |
| 8 | 4 | Receiver index | The initiator's index, copied from message 1. |
| 12 | 32 | Ephemeral public key | The responder's fresh key. |
| 44 | 16 | Empty, sealed | Contains nothing. The tag alone proves that the responder derived the same keys, so it owns its static key. |
| 60 | 16 | mac1 | As above. |
| 76 | 16 | mac2 | As above. |

After this message both sides derive two keys, one per direction. The responder waits for a transport message before sending any data, because only that proves the initiation wasn't a replay.

## 3. Cookie reply (64 bytes)

| Offset | Size | Field | Purpose |
|---|---|---|---|
| 0 | 1 + 3 | Type 3, reserved zeros | |
| 4 | 4 | Receiver index | Copied from the handshake message being answered. |
| 8 | 24 | Nonce | Random. |
| 32 | 32 | Cookie, sealed | A MAC of the sender's address. Repeating it in mac2 proves that the sender receives packets at that address. |

A responder sends this in place of doing expensive public-key operations when it is overloaded.

## 4. Transport data (32 bytes or more)

| Offset | Size | Field | Purpose |
|---|---|---|---|
| 0 | 1 + 3 | Type 4, reserved zeros | |
| 4 | 4 | Receiver index | Finds the session. |
| 8 | 8 | Counter | The encryption nonce. It also lets the receiver reject replays. |
| 16 | 16+ | IP packet, sealed | Padded with zeros to a multiple of 16 bytes to blur its length, but not beyond the tunnel's MTU. Empty in a keepalive. |

Each packet therefore grows by the padding and 32 bytes, plus 8 for UDP and 20 or 40 for IP. On a link with a 1500-byte MTU that leaves 1420 bytes in the worst case, which is the usual tunnel MTU.
