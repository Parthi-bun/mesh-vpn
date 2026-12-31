# 17. A service without root

**Decision:** On Linux, the service runs as a user of its own. Of everything that root may do, it can do a single thing: change the settings of the network (`CAP_NET_ADMIN`). systemd also keeps it from writing anywhere but in its own two directories, from looking into other processes and home directories, and from most system calls. `deploy/install.sh` sets this up, and `deploy/meshd.service` lists everything.

**Considered**

- *Root, but with fewer rights.* This is simpler, because files never change their owner. But many programs do anything for the user with the number 0, whatever its rights are. systemd is one of them: it would start any other program for it.
- *A user that only exists while the service runs,* like the one of the coordination server. systemd then moves the files to a place of its own. `meshctl up`, which runs as root, would have to deal with both places.
- *`meshd` gives up its rights by itself.* That would work without systemd as well. But somebody still has to create the user and its directories, and it would be more code in which a mistake matters. systemd has done this for years.

**Consequences**

- Somebody who takes control of `meshd` through a mistake in it gets this node's place in the mesh, and can redirect or block the traffic of this computer. They don't get the computer: no files of other users, and no other programs. What they can leave behind is in the node's own directory, `/var/lib/meshvpn`, and in the settings of the network. A new installation changes neither. So after a break-in, revoke the member, delete that directory, restart the computer, and join again.
- `meshctl up` still starts `meshd` as root and without all this. It is meant for trying things out, and for macOS, which has no such services.
- When the service takes over from a `meshd` that ran as root, the files of the node change their owner. When it is the other way round, root works in a directory that belongs to somebody with fewer rights. So root never follows a link there. Otherwise, whoever controls `meshd` could leave one behind, and have root empty some other file.
- systemd-resolved only lets root change how names are looked up, and asks polkit about everybody else. A rule allows the four settings that `meshd` needs. Versions of polkit before 0.106 don't understand such rules. With those, for example on Ubuntu 22.04, the service works, but the names of the other members don't.
