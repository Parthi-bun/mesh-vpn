# A server of your own

The mesh needs one computer that all others can reach: the coordination server, which is also the relay. `server.sh` installs it on a rented Linux server. The smallest one is enough for a small mesh. It needs:

- a public IPv4 address, and `systemd`, as in current versions of Debian and Ubuntu
- an SSH login as root, or as a user that may use `sudo` without a password
- port 443, open for TCP **and** UDP. Many providers have a firewall of their own, which has to let both through. If only UDP is blocked, the mesh works, but nodes behind a NAT can't find out their public addresses. Most connections then go through the relay.

Give the server a name if you own a domain. Nodes remember how to reach it, and with an address instead of a name, all of them would have to join again if it ever changed.

## Setting it up

On your own computer, create the key that controls the mesh. This prints a public key for the server:

```bash
bin/meshctl admin init
```

Then install the server. You can leave out its name if it has none:

```bash
deploy/server.sh root@203.0.113.5 PUBLIC_KEY control.example.com
```

This builds the programs, copies them there, and starts the server now and after every reboot. At the end, it prints an address that starts with `mesh://`. Your computer needs that:

```bash
bin/meshctl admin connect mesh://control.example.com:443/...
```

The next step is to [invite nodes](../README.md#a-mesh). The server doesn't run as root, and can only change files in its own directory. `ssh root@203.0.113.5 journalctl -u mesh-control` shows what it logs.

**Updating:** run `server.sh` again, with the same public key and name. Both are in `/etc/default/mesh-control` on the server. Connections between nodes go on meanwhile, except for those through the relay, which pause for a moment. If the server is a member of the mesh as well, others need up to 15 seconds to notice that it has restarted. All VPNs with WireGuard's protocol have this pause. The rest of the system needs updates as well. On Debian and Ubuntu, the package `unattended-upgrades` installs the important ones by itself.

## The server as a member

The other programs are installed there too, so the server can join its own mesh. That makes it easy to try out the mesh with a single computer at home. Nodes on Linux need the `nft` command. Ubuntu's images for servers include it. On Debian, run `sudo apt update` and `sudo apt install nftables` first.

`meshctl up` asks for the join key, and the second command has the VPN start after every reboot:

```bash
sudo meshctl up
```

```bash
sudo systemctl enable --now meshd
```

Both commands do the same, except that the service has [far fewer rights](../docs/decisions/0017-a-service-without-root.md). The first one starts `meshd` as root, which is meant for trying things out. The service takes over from it, and runs as a user of its own that can change the settings of the network, and nothing else. More options for it, such as `OPTIONS="-metrics 127.0.0.1:9586"`, go into `/etc/default/meshd`.

Everybody on the internet can try to break into the server, so leave it out of `from` in the [rules](../README.md#a-mesh). The other members can still connect to it, but it can't connect to them. This matters because you can't cut it off like a stolen laptop: revocations reach the nodes through the server, and whoever controls it could hold back its own.

## Other computers with Linux

The service also works on any other computer with `systemd`. This builds everything that belongs to it, here for an Intel or AMD processor:

```bash
deploy/package.sh linux amd64 mesh-vpn.tar.gz
```

Then on that computer, before the two commands above:

```bash
tar -xzf mesh-vpn.tar.gz && sudo mesh-vpn/install.sh
```

## Keeping a copy

Nodes only trust a server that has the same key as before, so keep a copy of its data. This stops the server for a moment:

```bash
deploy/backup.sh root@203.0.113.5 mesh-control.tar.gz
```

Make a new copy after you have invited somebody. Keep the file secret, because whoever has it can pretend to be the server.

If the server is lost, set up a new one with the copy. The name has to lead to the new server, and the old one must be off:

```bash
deploy/server.sh -copy mesh-control.tar.gz root@203.0.113.6 PUBLIC_KEY control.example.com
```

The copy may be older than your last decisions. Somebody who has been revoked since then is a member again, until your computer sends the newest policy:

```bash
bin/meshctl admin connect mesh://control.example.com:443/...
```

The server doesn't know nodes that have joined since the copy was made. They have to join again: use `meshctl admin revoke` and `meshctl admin invite` for each of them. Then stop the VPN there, delete `/var/lib/meshvpn` (on macOS, `/var/db/meshvpn`), and start it with the new join key.
