#!/usr/bin/env bash
# Finds out whether the commit that is checked out can be released as a version. It needs a clone with
# all tags, and GitHub's command line.
#
#   deploy/check-version.sh v0.1.0
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ $# -ne 1 ]; then
	echo "usage: deploy/check-version.sh VERSION" >&2
	exit 2
fi
readonly version=$1

refuse() {
	echo "$version can't be released: $1" >&2
	exit 1
}

commit=$(git rev-parse HEAD)
git merge-base --is-ancestor "$commit" origin/main || refuse "commit $commit isn't on main"
passed=$(gh run list --workflow ci.yml --commit "$commit" --status success --json databaseId --jq length)
[ "$passed" -gt 0 ] || refuse "CI hasn't passed for commit $commit"

awk -v version="$version" '
	$1 == "##" { found = $2 == version; next }
	found && NF { described = 1 }
	END { exit !described }' CHANGELOG.md || refuse "CHANGELOG.md doesn't say what is new"

# Everybody who follows the README gets the release that was published last. Only trials such as
# v0.2.0-rc.1 don't count.
if [[ $version != *-* ]]; then
	newest=$({ git tag --list 'v*'; echo "$version"; } | grep -v -e - | sort --version-sort | tail -n 1)
	[ "$version" = "$newest" ] || refuse "$newest is out already"
fi
