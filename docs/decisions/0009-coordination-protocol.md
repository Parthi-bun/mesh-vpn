# 9. JSON over one long request

**Decision:** Nodes and server talk JSON over HTTPS. A node sends one request to watch the mesh and keeps it open. The server answers with a line of JSON that describes the whole mesh, and another one after every change. The state is stored in SQLite.

**Considered**

- *Polling.* It is simpler, but a revocation would only arrive with the next poll.
- *Sending only what has changed.* It saves traffic, but both sides then have to agree on what the node already knows. A complete description can't get out of step. It grows with the number of members, and so does the number of recipients. For some hundred members that is nothing, and a mesh with thousands would need something better.
- *gRPC or WebSocket.* Both need another dependency for what a response that doesn't end does as well.
- *HTTP/2.* Requests would share a connection. If that connection has died without a sign, the next attempt can end up on it again. HTTP/1.1 opens a new one each time.
- *Certificates from a public authority.* They have to be renewed, and any authority could issue one to somebody else by mistake. The address of the server contains the hash of its key instead, and the administrator hands it out as part of the join key.

**Consequences**

- The server sends an empty line every 20 seconds. After a minute of silence, a node gives up and connects again. It waits longer after each failure, up to a minute, and by a random amount, so that not all nodes return at the same moment.
- Every update goes to everybody, and any member can cause one by connecting again. So each node gets up to ten of them at once, and then one every two seconds, which covers all changes in between. A change of the policy can be late by that much.
- The connection also shows who is online. Where a node can be reached is none of the server's business: nodes [tell each other](0011-relay-first.md).
- The relay needs a second connection, because an answer in JSON lines can't carry packets in both directions. It starts as an HTTP request as well, and then switches to a protocol of its own.
- A node identifies itself with a random token that it has picked when joining. The server stores only a hash of it.
- If the answer to a join request gets lost, the node repeats the same request. It has stored its key and token before the first attempt, so the server recognises it.
- SQLite comes from `modernc.org/sqlite`, a translation of the original to Go. It needs no C compiler, but it is by far the largest dependency. Only the server contains it.
