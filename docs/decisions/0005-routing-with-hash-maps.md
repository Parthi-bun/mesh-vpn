# 5. Routing with hash maps

**Decision:** The allowed IPs table is a hash map from prefix to peer, plus a list of the prefix lengths in use. A lookup tries each length, longest first.

**Considered**

- *A compressed trie,* as in the kernel and `wireguard-go`. Its cost doesn't depend on how many different prefix lengths there are, but it takes hundreds of lines of subtle code.
- *A list of prefixes, checked one by one.* The simplest, and used as the reference in tests. It gets slower with every peer.

**Consequences**

- The whole table is about thirty lines.
- A mesh gives each peer one or two host addresses, so a lookup costs one or two map accesses no matter how many peers there are. A table with dozens of different lengths would be better off with a trie.
