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
	device:FuzzReceive
	packet:FuzzParse
	replay:FuzzAgainstReference
	wire:FuzzParse
)

pids=()
for target in "${targets[@]}"; do
	package=${target%%:*} name=${target##*:}
	go test "./internal/$package" -run '^$' -fuzz "^$name\$" -fuzztime "$1" \
		-fuzzminimizetime 1s -parallel 1 -timeout 0 |
		awk -v package="$package" '{ print package ": " $0; fflush() }' &
	pids+=($!)
done

status=0
for pid in "${pids[@]}"; do
	wait "$pid" || status=1
done
exit "$status"
