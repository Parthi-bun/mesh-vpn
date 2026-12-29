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

**Updating:** run `server.sh` again, with the same public key and name. Both are in `/etc/default/mesh-control` on the server. Connections between nodes go on meanwhile, except for those through the relay, which pause for a moment. The rest of the system needs updates as well. On Debian and Ubuntu, the package `unattended-upgrades` installs the important ones by itself.

## The server as a member

The other programs are installed there too, so the server can join its own mesh. That makes it easy to try out the mesh with a single computer at home. Nodes on Linux need the `nft` command. Ubuntu's images for servers include it. On Debian, run `sudo apt update` and `sudo apt install nftables` first.

`meshctl up` asks for the join key, and the second command has the VPN start after every reboot:

```bash
sudo meshctl up
```

```bash
sudo systemctl enable --now meshd
```

`meshd.service` also works on any other Linux computer with the programs in `/usr/local/bin`.

Everybody on the internet can try to break into this computer, so leave it out of `from` in the [rules](../README.md#a-mesh). The other members can still connect to it, but it can't connect to them. This matters because you can't cut it off like a stolen laptop: revocations reach the nodes through the server, and whoever controls it could hold back its own.

## Keeping a copy

The server's key and database are in `/var/lib/private/mesh-control`. No node accepts a server with another key, so keep a copy:

```bash
ssh root@203.0.113.5 'systemctl stop mesh-control; tar -C /var/lib/private -cz mesh-control; systemctl start mesh-control' >mesh-control.tar.gz
```

To continue on a new server, set it up with `server.sh` and the same name, and then replace its data:

```bash
ssh root@203.0.113.6 'systemctl stop mesh-control; cd /var/lib/private && rm -rf mesh-control && tar -xz; systemctl start mesh-control' <mesh-control.tar.gz
```
