#!/usr/bin/env bash
# Runs every fuzz target at the same time, for the given duration each.
#
#   lab/fuzz.sh 1m
#   lab/fuzz.sh 8h
#
# Inputs that cause a failure are saved under testdata/fuzz in the package, where
# "go test" picks them up from then on.
#
# Go shrinks every input that reaches new code, for up to a minute each, and tries
# nothing new meanwhile. The limit of one second keeps the targets busy.
set -euo pipefail

if [ $# -ne 1 ]; then
	echo "usage: lab/fuzz.sh DURATION" >&2
	exit 2
fi
cd "$(dirname "${BASH_SOURCE[0]}")/.."

readonly targets=(
	config:FuzzParse
	coordinator:FuzzRequests
	device:FuzzReceive
	filter:FuzzIncoming
	names:FuzzAnswer
	node:FuzzUpdate
	packet:FuzzParse
	pq:FuzzMessages
	probe:FuzzUnmarshal
	relay:FuzzDecode
	replay:FuzzAgainstReference
	segment:FuzzJoin
	segment:FuzzSplit
	stun:FuzzParse
	wire:FuzzParse
)

# fuzz runs one target and reports whether it passed.
#
# When the time is up, Go sometimes mistakes its own expired deadline for a failure.
# That isn't one, unless there is also an input that failed.
fuzz() {
	local package=$1 name=$2 duration=$3 output=$logs/$1-$2
	go test "./internal/$package" -run '^$' -fuzz "^$name\$" -fuzztime "$duration" \
		-fuzzminimizetime 1s -parallel 1 -timeout 0 2>&1 |
		awk -v target="$package:$name" '{ print target ": " $0; fflush() }' |
		tee "$output" && return
	grep -q ':     context deadline exceeded$' "$output" && ! grep -q 'Failing input' "$output"
}

logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

pids=()
for target in "${targets[@]}"; do
	fuzz "${target%%:*}" "${target##*:}" "$1" &
	pids+=($!)
done

status=0
for pid in "${pids[@]}"; do
	wait "$pid" || status=1
done
exit "$status"
