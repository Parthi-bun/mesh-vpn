# 16. Batches that can't overtake each other

**Decision:** Up to four goroutines carry packets from the operating system to the network, and four carry them the other way. Each one takes a batch all the way: it reads up to 64 KiB, encrypts or decrypts them, and writes them. The goroutines take turns to read, and write in the order in which they have read. In between, they work at the same time.

**Considered**

- *A goroutine for each step.* `wireguard-go` works like this: one goroutine reads, several encrypt, and there is one for each peer that sends. Every batch wakes up two more goroutines on its way.
- *Letting packets overtake each other.* WireGuard allows it. But TCP takes packets in the wrong order for a sign of losses, and slows down.
- *One goroutine for each peer or connection.* This keeps the order, too. But then a single large transfer would still use only one processor, and that's where the limit matters most.

**Consequences**

- A single TCP connection can use several processors in each direction.
- It takes longer to wake up another goroutine than to encrypt a few packets. So a goroutine with a small batch keeps its turn, as long as nothing before it is unfinished. The second half of that rule is important. At first, it was missing: a goroutine with two packets kept the turn, and waited for the 45 packets before them to be written. Meanwhile nobody could read, and there was no gain at all. Now that the largest TCP packets fit into a single call (see below), such small batches are rare, and the rule [hardly makes a difference](../performance.md#what-didnt-help) for a single connection. It stays, because other traffic may bring them back.
- A goroutine that hands over its turn also gives up its processor, and moves to another one. Without this, the gain was gone as well. When a goroutine wakes up another and carries on, Go lets the other one wait for about 50 µs before a free processor takes it over. By then, the batch is almost finished.
- A batch should leave with a single system call, and one call sends at most 65,507 bytes. For the largest TCP packets, that isn't enough: Linux can divide them into 47 parts, which become 47 datagrams of 1452 bytes, and only 45 of those fit. The other two needed a call of their own. So the TUN device asks for TCP packets of at most 45 parts.
- Only encryption and decryption happen in any order. Packets get their numbers while it is the goroutine's turn to read. On the other side, everything after decryption waits for its turn to write: checking the numbers, noting where the peer is, and asking the packet filter. At first, that part wasn't in order, and large UDP packets got lost. They travel in fragments, and the filter only recognises the later ones after it has seen the first. But a small batch with the last fragments was often decrypted before the large one with the first.
- Each goroutine has its own memory for a batch. All of them together take about half a megabyte.
