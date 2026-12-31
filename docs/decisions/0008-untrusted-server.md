# 8. A coordination server that nodes don't trust

**Decision:** The server is a messenger. The administrator signs who belongs to the mesh and what members may do, with a key that stays on their own computer. Every node checks these signatures itself.

A node gets in like this:

1. The administrator signs an invite. It contains a name, an address, tags, and a public key made for this purpose. The server gets a copy.
2. The matching private key is a part of the join key, which goes to the new node directly.
3. The node creates its own WireGuard key and signs the public half and its [ML-KEM support](0012-two-handshakes.md) with the key from the invite. The private half never leaves the node.
4. The server passes both signatures on. Together they prove to every node that the administrator has let this one in.

The server never sees the join key, so it can't use an invite itself.

**Considered**

- *A server that decides.* This is simpler and common. But whoever controls the server can add a node of their own and reach everything that members can reach.
- *The administrator signs the key of each node.* The invite would be unnecessary, but every new node would have to wait until the administrator has approved it. With an invite, their part is done in advance.
- *The server assigns addresses,* as the first plan for this project had it. An address decides whose packets a node accepts, so it belongs to what is signed. The administrator's computer picks the lowest one that is free.
- *A list of members that the administrator signs as a whole.* The server couldn't hide anybody, but the list would need a new signature whenever a node joins.

**What a compromised server can still do**

| It can | It can't |
|---|---|
| Hide new members from others, or refuse to serve | Remove a member that a node knows |
| Withhold a new policy, so that a stolen laptop keeps its access for longer, and its name as well, even if another computer has been given that | Change the policy, or bring back an older one |
| See names, addresses, tags, rules, and when and from where nodes are online | See or change what is inside the tunnels |
| Stop relaying, or see who talks to whom, because every connection [starts on the relay](0011-relay-first.md) | Interrupt a direct connection that exists, because nodes tell each other where they are |
| Tell a node a wrong external address, so that a new direct connection leads through a computer of its own | Read or change anything there either |
| Accept a join key that has expired | Use an invite whose join key it doesn't have |

The most serious one is withholding a policy. Nodes could insist on a fresh signature every few hours, but then the administrator's key would have to be online all the time.

If a join key leaks as well, a compromised server and the thief can get a node in together. If the key is unused, or if a node hasn't heard of its real owner, that node has no reason to object. All others stick to the member they have seen first. So a join key that is no longer needed should be revoked.

**Consequences**

- To remove a node, the administrator signs a policy that revokes its invite. All others then drop the tunnel to it. They enforce this themselves, so it doesn't matter what is on the stolen laptop, or whether it is online.
- Revocations stay in the policy forever. The proof that a node was once invited never expires, so without them, the server could bring it back.
- Rules are enforced by the node that receives a connection. The sender may be the one that is compromised, and it could run a modified program.
- A node remembers what it has accepted, so the server can't make it forget. That is also why the mesh works while the server is down, even if nodes restart.
- The administrator's computer keeps a record of its own decisions. It asks the server for any that are missing there, and accepts only what has the administrator's signature. If its file is lost, so is control over the mesh: nodes keep working, but nobody can be added or removed.
- Policies are numbered by the time at which they were signed, and nodes refuse older ones. A new node hasn't seen any, so its invite says which one was in force.
- If the administrator continues with an old copy of their file, it first catches up with what the server has. A hostile server could hide something, and then the next policy would lack some revocations. Nodes that have seen them don't forget them, but new nodes wouldn't know. So the newest copy is still the best one.
