#!/bin/sh
# Installs the programs next to this script, and updates them if they are there already. With
# systemd, it also installs their services.
#
#   sudo ./install.sh                          for a member of a mesh, and for every update
#   sudo ./install.sh PUBLIC_KEY NAME[:PORT]   for the coordination server, which starts at once
#
# PUBLIC_KEY is what "meshctl admin init" has printed. NAME:PORT is how the nodes reach the server.
# It can also be an address, and the usual port is 443. At the end, this prints the address for
# "meshctl admin connect".
set -eu
cd "$(dirname "$0")"

fail() {
	echo "$1" >&2
	exit 1
}

[ $# = 0 ] || [ $# = 2 ] || fail "usage: install.sh [PUBLIC_KEY NAME[:PORT]]"
[ "$(id -u)" = 0 ] || fail "only root can install this: try it with sudo"
# A server that already runs would stop if one of these was wrong.
if [ $# = 2 ]; then
	key=$1 host=$2
	case $host in *:*) ;; *) host=$host:443 ;; esac
	echo "$key" | grep -Eqx '[A-Za-z0-9+/]{43}=' || fail "$key isn't a public key"
	echo "$host" | grep -Eqx '[A-Za-z0-9.-]+:[0-9]{1,5}' || fail "$host isn't a name or an IPv4 address with a port"
	[ -d /run/systemd/system ] || fail "the server needs systemd: see the README for how to start it by hand"
fi

# Where systemd keeps the data of a service whose user only exists while it runs.
data=/var/lib/private/mesh-control
if [ -e copy.tar.gz ]; then # deploy/server.sh has put it there.
	[ ! -e $data ] || fail "this server has data already: to continue with the copy, first stop mesh-control and delete $data there"
	install -d -m 700 "$(dirname $data)"
	tar -C "$(dirname $data)" -xzf copy.tar.gz
fi

install -d /usr/local/bin
install meshctl meshd mesh-control natprobe /usr/local/bin/
[ -d /run/systemd/system ] || exit 0

systemd-sysusers --inline 'u meshd - "Member of a mesh"'
if [ -d /etc/polkit-1/rules.d ]; then
	install -m 644 meshd.rules /etc/polkit-1/rules.d/50-meshd.rules
fi
install -m 644 mesh-control.service meshd.service /etc/systemd/system/
systemctl daemon-reload
if [ $# = 0 ]; then
	systemctl try-restart mesh-control meshd # If they run already, this is an update.
	exit 0
fi

printf 'ADMIN=%s\nHOST=%s\n' "$key" "$host" >/etc/default/mesh-control
systemctl enable --quiet mesh-control
systemctl restart mesh-control
systemctl try-restart meshd # Only if this computer is a member of the mesh as well.

# The server logs its address as soon as it is ready.
run=$(systemctl show --property InvocationID --value mesh-control)
for _ in 1 2 3 4 5 6 7 8 9 10; do
	if journalctl "_SYSTEMD_INVOCATION_ID=$run" --output cat | grep -o 'mesh://[^ "]*'; then
		exit 0
	fi
	sleep 1
done
echo "the server doesn't start:" >&2
journalctl --unit mesh-control --lines 20 --no-pager >&2
exit 1
