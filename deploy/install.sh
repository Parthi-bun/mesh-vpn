#!/bin/sh
# Installs the programs and services in the current directory. deploy/server.sh runs this on the
# server, after it has copied everything there.
set -eu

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
