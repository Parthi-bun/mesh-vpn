#!/bin/sh
# Installs the programs and services in the current directory. deploy/server.sh runs this on the
# server, after it has copied everything there.
set -eu

# Where systemd keeps the data of a service whose user only exists while it runs.
data=/var/lib/private/mesh-control
if [ -e copy.tar.gz ]; then
	if [ -e $data ]; then
		echo "this server has data already: to continue with the copy, first stop mesh-control and delete $data there" >&2
		exit 1
	fi
	install -d -m 700 "$(dirname $data)"
	tar -C "$(dirname $data)" -xzf copy.tar.gz
fi

install mesh-control meshd meshctl /usr/local/bin/
install -m 644 mesh-control.service meshd.service /etc/systemd/system/
install -m 644 mesh-control.env /etc/default/mesh-control
systemctl daemon-reload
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
