# 15. A DNS server for nothing but the mesh

**Decision:** Every member can be reached by name, such as `web.mesh.internal`. `meshd` contains a small DNS server that knows these names, and the system asks it for them. All other names go to the usual servers, as before. When `meshd` ends for any reason, the system forgets about the server.

**Considered**

- *Lines in `/etc/hosts`.* Every program reads them. But the user and other programs change the same file, and after a crash the lines would stay, with addresses that may belong to someone else by then.
- *Being the DNS server for everything.* Some VPNs work like this. `meshd` would then see every name that anyone on the computer looks up, and nothing on the internet could be found while it doesn't work.
- *Asking the coordination server.* It could answer with a different member, which would also be allowed to answer. The names come from the invites instead, which the administrator has signed. No two members have the same one.
- *A library for DNS.* This server only has to understand one kind of question, and gives one kind of answer. That takes 150 lines. The tests ask it with Go's own DNS client, and with random messages.

**Consequences**

- ICANN has reserved `.internal` for private networks, so these names will never exist on the internet.
- macOS has a setting for VPNs that is limited to one domain. It belongs to the program that makes it, which is Apple's `scutil`. `meshd` keeps it running, and it ends together with `meshd`.
- On Linux, this needs `systemd-resolved`, where such a setting belongs to a network interface and disappears with it. Many distributions use it, Ubuntu and Fedora among them. Without it, `meshd` logs a warning, and members can only be reached by address.
- Any network can claim to be responsible for a domain, which its router tells everyone by DHCP. `systemd-resolved` asks whoever has claimed the longest one that fits. With `web.mesh.internal`, a hostile Wi-Fi could therefore have led all connections to a computer of its own. So `meshd` claims the complete name of every member too. If a network does the same, `systemd-resolved` asks both, and the answer from the same computer comes first. [A test](../../lab/local/names_linux_test.go) plays such a network. The limit is 256 domains, so in a mesh with more members, some names aren't protected.
- While `meshd` is off, nobody protects the names, and any network can answer them. So a name proves nothing by itself. Programs such as `ssh` still have to check who they are talking to.
- The server listens on the node's own address in the mesh. If the setting for an interface contains 127.0.0.1, `systemd-resolved` accepts that, but never gets an answer. The system picks the port, since there may be another DNS server on the usual one. If a rule lets other members connect to every port, they can ask the server too, but it only tells them what they already know.
- `systemd-resolved` looks after the network of the whole system, and not after those of containers. It recognises an interface by its number, and a container has the same numbers again. In an experiment, `meshd` in a network namespace changed the DNS server of the computer's own Ethernet interface. Now it checks where it is first.
- On Linux, programs find out from `/etc/resolv.conf` whom to ask. Usually, `systemd-resolved` writes this file. If a system has its own, that has to contain 127.0.0.53, the address of `systemd-resolved`. Otherwise, programs don't find any member by name.
- The short name, such as `web`, also works on macOS and with `systemd-resolved` 255, but not with version 249, and not with an `/etc/resolv.conf` of the system's own. Other networks can have a `web` as well, so only the complete name is sure to lead to the member.
- Some programs don't ask the system, such as browsers that use DNS over HTTPS. They may not find the names.
- If a program asks for a name before the member has joined, macOS remembers for at least a minute that there is no such name.
- When somebody is removed from the mesh, the system can remember the name for up to a minute. The address stops working at once.
