# A server of your own

The mesh needs one computer that all others can reach: the coordination server, which is also the relay. The [README](../README.md#set-it-up) shows how to set it up. The smallest computer that you can rent is enough for a small mesh. It needs:

- a public IPv4 address, and `systemd`, as in current versions of Debian and Ubuntu
- port 443, open for TCP **and** UDP. Many providers have a firewall of their own, which has to let both through. If only UDP is blocked, the mesh works, but nodes behind a NAT can't find out their public addresses. Most connections then go through the relay.

Give the server a name if you own a domain. Nodes remember how to reach it, and with an address instead of a name, all of them would have to join again if it ever changed.

The server doesn't run as root, and can only change files in its own directory. `journalctl -u mesh-control` shows what it logs.

## Setting it up with SSH

If you have this repository and Go on your own computer, a single command there does everything that the README describes for the server. It needs an SSH login as root, or as a user that may use `sudo` without a password:

```bash
deploy/server.sh root@203.0.113.5 PUBLIC_KEY control.example.com
```

This builds the programs, copies them there, and starts the server now and after every reboot. You can leave out its name if it has none. At the end, it prints the address for `meshctl admin connect`.

## Updating

On the server and on every member, install the newer programs as in the [first step](../README.md#set-it-up) of the README. Services that run already start again with them. If one of them doesn't, or if something else goes wrong, `install.sh` says so and fails. A VPN that `meshctl up` has started, as always on macOS, only uses the new programs after `sudo meshctl down` and `sudo meshctl up`. For the server, you can also run `server.sh` again, with the same public key and name. Both are in `/etc/default/mesh-control` on the server.

Connections between nodes go on meanwhile, except for those through the relay, which pause for a moment. If a member itself restarts, others need up to 15 seconds to notice that. All VPNs with WireGuard's protocol have this pause.

The rest of the system needs updates as well. On Debian and Ubuntu, the package `unattended-upgrades` installs the important ones by itself.

## The server as a member

The other programs are installed there too, so the server can join its own mesh. That makes it easy to try out the mesh with a single computer at home. Nodes on Linux need the `nft` command. Ubuntu's images for servers include it. On Debian, run `sudo apt update` and `sudo apt install nftables` first.

`meshctl up` asks for the join key, and the second command has the VPN start after every reboot:

```bash
sudo meshctl up
```

```bash
sudo systemctl enable --now meshd
```

Both commands do the same, except that the service has [far fewer rights](../docs/decisions/0017-a-service-without-root.md). The first one starts `meshd` as root, which is meant for trying things out. The service takes over from it, and runs as a user of its own that can change the settings of the network, and nothing else.

`meshctl down` stops both, until the next reboot or `systemctl start`. Right after a crash, or if the service can't start, it finds nothing to stop, but systemd tries again every two seconds. Then use `sudo systemctl stop meshd`.

More options for the services go into `/etc/default/meshd` and `/etc/default/mesh-control`, for example `OPTIONS="-metrics 127.0.0.1:9586"`. They count from the next start.

Everybody on the internet can try to break into the server, so leave it out of `from` in the [rules](../README.md#set-it-up). The other members can still connect to it, but it can't connect to them. This matters because you can't cut it off like a stolen laptop: revocations reach the nodes through the server, and whoever controls it could hold back its own.

## Keeping a copy

Nodes only trust a server that has the same key as before, so keep a copy of its data. The scripts for that use SSH like the one above. They aren't in the releases, so you need a clone of this repository. Releases unpack to a directory called `mesh-vpn`, so give it another name:

```bash
git clone https://github.com/Parthi-bun/mesh-vpn mesh-vpn-source
cd mesh-vpn-source
```

This stops the server for a moment:

```bash
deploy/backup.sh root@203.0.113.5 mesh-control.tar.gz
```

Make a new copy after you have invited somebody. Keep the file secret, because whoever has it can pretend to be the server. If anything goes wrong, `backup.sh` fails, and an older copy stays as it is. It also fails if the new copy is complete, but the server hasn't started again.

If the server is lost, set up a new one with the copy. The name has to lead to the new server, and the old one must be off:

```bash
deploy/server.sh -copy mesh-control.tar.gz root@203.0.113.6 PUBLIC_KEY control.example.com
```

The copy may be older than your last decisions. Somebody who has been revoked since then is a member again, until your computer sends the newest policy:

```bash
meshctl admin connect mesh://control.example.com:443/...
```

The server doesn't know nodes that have joined since the copy was made. They have to join again: use `meshctl admin revoke` and `meshctl admin invite` for each of them. Then stop the VPN there, delete `/var/lib/meshvpn` (on macOS, `/var/db/meshvpn`), and start it with the new join key.

## Without systemd

`install.sh` only starts the server with `systemd`. On anything else, start it in whatever way programs are started there, for example like this:

```bash
sudo mesh-control -admin PUBLIC_KEY -host control.example.com:443 -data /var/lib/mesh-control
```

It prints the address for `meshctl admin connect`, and keeps its key and its database in the directory after `-data`. As a user other than root, it needs a port of 1024 or above.
