#!/usr/bin/env bash
# Tests the VPN on this computer, which becomes a member of a small mesh for a few seconds. This
# needs root for the network interfaces and firewall rules, all of which are gone at the end.
#
#   lab/local/run.sh [TEST OPTIONS...]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

programs=$(mktemp -d)
trap 'rm -rf "$programs"' EXIT
go build -race -o "$programs/" ./cmd/meshd ./cmd/mesh-control
go build -o "$programs/" ./cmd/meshctl # The race detector would add a second to every command.
# Only the tests themselves run as root, so that all files in Go's cache still belong to the user.
go test -tags lab -count=1 -v -exec sudo ./lab/local -programs "$programs" "$@"
