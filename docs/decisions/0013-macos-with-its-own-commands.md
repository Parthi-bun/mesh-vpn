# 13. macOS with its own commands

**Decision:** On a Mac, `meshd` creates its network interface itself, and has `ifconfig`, `route` and `pfctl` do the rest. When `meshd` ends for any reason, the kernel removes the interface, with its address and route. It would keep the firewall rules, though. So a second, tiny process waits for the end of `meshd` and then removes them, even after a crash. The same happens on Linux.

**Considered**

- *A Network Extension.* This is how Apple wants VPNs to be built. The system then starts the VPN by itself and shows it in its settings. But an extension has to be part of an app that is signed with a paid developer account, so nobody else could build this project and use it.
- *Talking to the kernel instead of running commands.* Apple doesn't document the interface of `pf`, the firewall. `pfctl` belongs to the system, and so it always fits the kernel. The other commands run only once, when the VPN starts.
- *Removing old rules at the next start.* After a crash, they would stay for as long as nobody starts the VPN again. A network that really uses the same addresses would be out of reach, and nothing would say why.
- *No firewall rules.* A Mac refuses packets for the address of its tunnel if they arrive somewhere else. But it stops doing so when it shares its internet connection, and it always accepts packets that pretend to come from a member. It also sends packets for a member to the Wi-Fi if that claims to know a better way, as [record 10](0010-packet-filter.md) explains. [A test](../../lab/local/neighbour_darwin_test.go) shows that all of this happens without the rules.

**Consequences**

- The interface is called `utun` and a number, which the system picks. Other VPNs and some of Apple's services have such interfaces too.
- For macOS, this is a cable with a single computer at the other end. The rest of the mesh needs a route. If there already is one for the same network, `meshd` doesn't start. If the Mac joins such a network later, macOS replaces the route, and doesn't bring it back afterwards. Nothing leaves the tunnel then, but the mesh is out of reach until `meshd` starts again.
- Linux never sends out packets for its own address. macOS sends them into the tunnel, so `meshd` hands them back.
- `pf` is off by default. `meshd` turns it on, and off again unless another program needs it too, which `pf` keeps count of.
- The rules are below `com.apple/`, because the original `/etc/pf.conf` only includes rules from there. In return, they survive when that file is loaded again. `meshd` refuses to start if the line for it is missing. It doesn't notice if somebody turns `pf` off later, or loads completely different rules.
- The second process holds a lock until the rules are gone. Without it, a `meshd` that starts right after a crash could lose its new rules to the process that cleans up the old ones. If both processes are killed at once, the rules stay until the next start.
- After the end, an empty set of rules and an empty file for the lock are left until the Mac restarts. No command can remove the name of the first, and a lock doesn't work if its file can be replaced.
- One Mac can't be divided into several, as the lab does with Linux. The tests make it a member of a mesh with one other, which sends every packet back with the two addresses swapped. So the Mac talks to itself, but through the tunnel.
