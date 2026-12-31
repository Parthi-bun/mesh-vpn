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
	# The key has 32 bytes, so its last character only stands for four bits.
	echo "$key" | grep -Eqx '[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=' || fail "$key isn't a public key"
	echo "$host" | grep -Eqx '[A-Za-z0-9.-]+:[1-9][0-9]{0,4}' || fail "$host isn't a name or an IPv4 address with a port"
	[ "${host##*:}" -le 65535 ] || fail "there is no port ${host##*:}"
	[ -d /run/systemd/system ] || fail "the server needs systemd: deploy/README.md in the repository says how to start it without"
fi

# The disk can be full, or somebody can interrupt this. So whatever is new has to be complete before it
# replaces something, or before a program uses it.
install -d /usr/local/bin
programs=$(mktemp -d /usr/local/bin/.new.XXXXXX)
data=
trap 'rm -rf "$programs" ${data:+"$data"}' EXIT

# deploy/server.sh has put this file here if the server should continue with the data of another one.
if [ $# = 2 ] && [ -e copy.tar.gz ]; then
	# Where systemd keeps the data of a service whose user only exists while it runs.
	private=/var/lib/private
	[ ! -e $private/mesh-control ] ||
		fail "this server has data already: to continue with the copy, first stop mesh-control and delete $private/mesh-control there"
	install -d -m 700 $private
	data=$(mktemp -d $private/.new.XXXXXX)
	tar -C "$data" -xzf copy.tar.gz
	for file in server.key mesh.db; do
		[ -s "$data/mesh-control/$file" ] || fail "the copy lacks the server's $file"
	done
	mv "$data/mesh-control" $private/
fi

install meshctl meshd mesh-control natprobe "$programs/"
mv -f "$programs"/* /usr/local/bin/
[ -d /run/systemd/system ] || exit 0

systemd-sysusers --inline 'u meshd - "Member of a mesh"'
install -D -m 644 meshd.rules /etc/polkit-1/rules.d/50-meshd.rules # polkit itself may be installed later.
install -m 644 mesh-control.service meshd.service /etc/systemd/system/
systemctl daemon-reload
if [ $# = 0 ]; then
	# If they run already, this is an update. systemctl waits until they are ready, and fails if they don't start.
	systemctl try-restart mesh-control meshd
	exit 0
fi

settings=/etc/default/mesh-control
others=$(grep -Ev '^(ADMIN|HOST)=' $settings 2>/dev/null || true) # Such as OPTIONS.
printf 'ADMIN=%s\nHOST=%s\n%s\n' "$key" "$host" "$others" >$settings.new
mv $settings.new $settings
systemctl enable --quiet mesh-control
if ! systemctl restart mesh-control; then
	journalctl --unit mesh-control --lines 20 --no-pager >&2
	fail "the server doesn't start"
fi
systemctl try-restart meshd # Only if this computer is a member of the mesh as well.

# The server has logged its address before it was ready, but the log may need a moment.
for _ in 1 2 3 4 5 6 7 8 9 10; do
	run=$(systemctl show --property InvocationID --value mesh-control)
	if journalctl "_SYSTEMD_INVOCATION_ID=$run" --output cat | grep -o 'mesh://[^ "]*'; then
		exit 0
	fi
	sleep 1
done
fail "the server runs, but its address isn't in the log: journalctl --unit mesh-control"
