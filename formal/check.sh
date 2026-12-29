#!/usr/bin/env bash
# Check the WireGuard lemmas and the mesh extension. Pass a local copy
# of wireguard.m4 to run without a network connection.
set -euo pipefail
dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Fetch exactly the model we checked, without running the upstream Makefile.
revision=a61c234daa9f948062e8a1b473c6a1be05f538d0
if [[ $# -eq 0 ]]; then
	curl -fsSL --retry 3 --max-time 90 \
		"https://git.zx2c4.com/wireguard-tamarin/plain/wireguard.m4?id=$revision" \
		-o "$tmp/wireguard.m4"
else
	cp "$1" "$tmp/wireguard.m4"
fi
cd "$tmp"
echo 'ca2b7aa00e50df421fc2df92c553ca044543713337ef2d9d6b2f1a058e8b4e1e  wireguard.m4' | shasum -a 256 -c -

# Keep all the original rules and lemmas. Append ours before the closing "end".
m4 wireguard.m4 | sed '/^end$/,$d' > wireguard.spthy
cat "$dir/mesh-lemmas.inc" >> wireguard.spthy
echo end >> wireguard.spthy

# The prover can exit successfully even if a lemma is still open. Require
# a verified result for every lemma and print the summary in the CI log.
prove() {
	local model=$1 count=$2
	shift 2
	if ! tamarin-prover --prove --quit-on-warning --derivcheck-timeout=60 "$@" \
			"$model" +RTS -N2 -RTS > proof.log; then
		cat proof.log
		return 1
	fi
	awk -v count="$count" '
		/^summary of summaries:/ {summary=1}
		summary {print}
		summary && /\((all-traces|exists-trace)\):/ {
			total++
			if ($3 == "verified") verified++
		}
		END {exit !(total == count && verified == count)}
	' proof.log
}

prove wireguard.spthy 13 --heuristic=i
prove "$dir/mesh.spthy" 9
prove "$dir/membership.spthy" 3
