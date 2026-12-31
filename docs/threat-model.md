# Threat model

**Nobody outside this project has audited it. Don't use it where your safety depends on it.**

This page says what the VPN protects, from whom, and what it can't protect. Every claim comes with the test, the proof or the decision record behind it.

## What it protects

- **What members send each other,** today and from recordings that somebody opens later.
- **Who belongs to the mesh,** and who may reach what. Only the administrator decides that.
- **The computers** on which the programs run.
- **Keys:** the administrator's, the server's, that of each node, and those in unused invites.
- **The connections themselves.** They should go on when somebody interferes, as far as that is possible.

## Who might attack it

### Anybody on the internet

They can send whatever they like to a node, and to the server.

- A node doesn't answer anybody who doesn't know its public key, and doesn't create a session for anybody but members ([test](../internal/device/device_test.go)).
- During a flood, a node first has senders prove that they receive packets at their address, as WireGuard prescribes. Members can still connect ([test](../lab/cookies_test.go)).
- Everything that reads messages from strangers is tested with [random ones](../lab/fuzz.sh). It is written in Go, without `unsafe`, so a mistake there can end the program, but can't overwrite its memory. Some of its libraries do use `unsafe`, above all the server's database.
- The server refuses requests that are large, slow or numerous ([test](../internal/coordinator/coordinator_test.go)). With enough computers, somebody can keep it busy all the same. Then direct connections go on, but those through the relay don't, and there is no news about the mesh.
- The server tells everybody their own address (STUN). With all headers, its answers are at most about twice as large as the questions, so it is of little use for flooding somebody else.

### Somebody on the way

This can be the owner of a Wi-Fi, an internet provider, or anybody else who sees the packets, and can drop, change, repeat or invent some.

- They can't read or change the content. The handshake is WireGuard's, for which there are [proofs](../formal/README.md). The implementation is tested against the ones of Linux and `wireguard-go`.
- The keys of a connection are replaced every two minutes while it is in use, and old ones are forgotten ([test](../internal/device/device_test.go)). Somebody who steals the key of a node later can't open older recordings with it ([proof](../formal/README.md)).
- A repeated packet is recognised, and a forged one doesn't move a connection elsewhere ([test](../internal/device/device_test.go)).
- A Wi-Fi can tell computers to send it the packets for a certain address, or claim to know a name. Neither gets it packets that are meant for the mesh ([packets](decisions/0010-packet-filter.md), [names](decisions/0015-a-dns-server-for-the-mesh.md)).
- They do see that this is WireGuard, which addresses talk to each other, when, and how much. They can block it. Connections then take the relay, which looks like a website, but isn't disguised as one.
- While two members look for a direct path and keep it, their messages carry a label, which is always the same for these two. It doesn't say who they are. But somebody who can watch several networks sees that a laptop from one of them is now in another.

### Somebody who waits for a quantum computer

Recordings of today's packets could become readable once somebody builds a large enough one. Two members agree on a key with ML-KEM-768 before they send anything else, so for their connections, such a recording is worthless ([proofs](../formal/README.md), [how it works](decisions/0012-two-handshakes.md)).

This doesn't help against somebody who already has such a computer while the members connect: signatures and the handshake itself still use elliptic curves. It also doesn't cover what the relay sees, or the messages by which nodes find a direct path.

### Whoever controls the server

The server passes on what the administrator has signed. Nodes check every signature themselves, so it can't add a member, change a rule, or bring back an old one ([test](../internal/node/mesh_test.go), [proof](../formal/README.md)). It never has the keys to the tunnels.

It can still do harm:

- **It can keep back a decision.** The most serious case is a stolen laptop that the administrator has already revoked. Its access lasts until the other nodes hear of it.
- It sees the names, tags and rules of the whole mesh, who is online, and from which address.
- It sees who talks to whom, and when that begins, because every connection [starts on the relay](decisions/0011-relay-first.md). For as long as it stays there, the server also sees how much they send.
- It can stop working. Members that have a direct connection keep it.

[Record 8](decisions/0008-untrusted-server.md) has the complete list, and the reasons.

### A member that has turned hostile

This is any computer in the mesh with a virus on it.

- It reaches only what the rules allow. The node at the other end checks that for every packet, so a modified program doesn't help ([test](../internal/filter/filter_test.go)).
- It can't pretend to be another member, because an address only counts together with the right key ([test](../internal/device/device_test.go)).
- It knows the names, addresses, tags and rules of all members, because every node does.
- It can have others send small packets to up to 32 addresses of its choice, about ten per second to each. Those inside the mesh are excluded ([record 11](decisions/0011-relay-first.md)).
- It can send so much through the relay that others wait longer.

### Somebody who gets hold of a join key

Whoever uses a join key first becomes that member, with its name, its tags, and everything that the rules allow it. The key works once, and for 24 hours unless `meshctl admin invite -valid` says otherwise. So send it in a way that nobody else can read, for example with an encrypted messenger. If the computer that it was meant for can't join because the key has been used already, revoke the member at once.

Together with whoever controls the server, a thief can even use a key that has expired ([record 8](decisions/0008-untrusted-server.md)).

### A thief, or somebody who has left

The administrator revokes the member. All other nodes that are online drop their connections to it within seconds, whatever program runs on the stolen computer ([test](../internal/node/mesh_test.go)). Nodes that are offline do so once they reach the server again.

Until then, the thief has whatever access the computer had. Its key is in a file that only `meshd` and root can read, but which isn't encrypted. Encrypt the disks of laptops.

### Another user of the same computer

**They can use the VPN.** The rules are about computers and not about their users, so every program on a member reaches what that member may reach, whoever has started it. The other way round, if the rules let others connect to a port of the member, any user can offer something there.

They can't take over the member. Files with keys are only readable by their owner, on nodes as well as on the server ([test](../internal/coordinator/coordinator_test.go)), and so is the socket through which `meshctl` talks to `meshd`. The keys of members, server and administrator, join keys and tokens don't appear in any log, not even in the detailed one ([test](../internal/node/logs_test.go)).

If somebody turns on the metrics, everybody who can reach their address can read them, without a password. They contain names of members and amounts of data.

### Somebody who finds a mistake in these programs

On Linux, the services don't run as root. The one of a member can change the settings of the network, and nothing else. The one of the server can use ports below 1024, and nothing else. Neither can change files of anybody else, or read private ones ([record 17](decisions/0017-a-service-without-root.md), [test](../deploy/test.sh)).

Somebody who controls `meshd` still has this node's place in the mesh, and can redirect the traffic of the computer. Started with `meshctl up`, and always on macOS, `meshd` runs as root. Then they have the whole computer.

### Somebody who changes these programs before they are installed

The programs use few others: Go's own extended library, and on the server a translation of SQLite. The versions and their checksums are part of the repository. Every change is checked for [known vulnerabilities](../.github/workflows/ci.yml).

GitHub builds the [releases](https://github.com/Parthi-bun/mesh-vpn/releases) from this repository, and signs for each archive which commit it comes from. `gh attestation verify FILE --repo Parthi-bun/mesh-vpn` checks that. Whoever doesn't want to trust GitHub can build the programs with `deploy/package.sh`, and gets the same ones, byte for byte.

## What it can't protect

- **A computer that somebody else controls.** Whoever is root on a member's computer can read and do whatever the member can.
- **The administrator's key.** Whoever has it decides everything. It is in a single file that only its owner can read, but it isn't encrypted.
- **The fact that there is a VPN.** Nothing hides that from an internet provider or a government, and it is easy to block.
- **Anonymity.** The server and the other members know where a node is.
- **Sizes and times.** Packets are padded a little, as in WireGuard, but somebody who watches them can still guess a lot.
- **The connection to the internet.** Somebody with enough bandwidth can fill it.
- **Keys in memory.** Go can't erase them for certain. Somebody who can read the memory of `meshd`, or what the system has moved from there to the disk, may find old ones.
- **Differences in time that reveal a key.** The cryptography comes from Go's own libraries, which avoid them. Nobody has measured this for the rest.

## If you find something

Please don't publish a weakness right away. [Open an issue](https://github.com/Parthi-bun/mesh-vpn/issues) that says you have found one, but not what it is. The answer there will say how to send the details in private.
