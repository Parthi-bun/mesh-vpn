#!/usr/bin/env bash
# Get the pinned releases for GitHub's Linux x86-64 runners.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

(
	cd "$tmp"
	curl -fsSL --retry 7 --retry-all-errors --max-time 180 -o tamarin.tar.gz \
		https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz
	curl -fsSL --retry 7 --retry-all-errors --max-time 180 -o maude.zip \
		https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip
	sha256sum -c - <<'SHA256'
201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6  tamarin.tar.gz
72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c  maude.zip
SHA256
	tar -xzf tamarin.tar.gz
	unzip -q maude.zip
)
PATH="$tmp:$PATH" "$(dirname "${BASH_SOURCE[0]}")/check.sh"
