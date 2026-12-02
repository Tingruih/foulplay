#!/usr/bin/env bash
# One-time: put foulplay's commits on top of the real upstream ipatool history.
#
# The fork started from a GitHub zip snapshot (root commit "Import upstream
# ipatool snapshot"), which shares no history with upstream, so `git merge`
# has no common ancestor. This finds the upstream commit whose tree is
# identical to the snapshot and rebases every later commit onto it.
#
# Usage: tools/adopt-upstream-history.sh [--base <upstream-commit>] [<upstream-ref>]
#   --base        use this upstream commit instead of searching for a tree match
#   upstream-ref  branch to search (default: upstream/main)
#
# A backup branch <current>-pre-adopt is left pointing at the old history.
set -euo pipefail

base=""
if [ "${1:-}" = "--base" ]; then
	base=${2:?--base needs a commit}
	shift 2
fi
ref=${1:-upstream/main}

cd "$(git rev-parse --show-toplevel)"

if ! git diff --quiet || ! git diff --cached --quiet; then
	echo "error: commit or stash your changes first" >&2
	exit 1
fi

if ! git remote get-url upstream >/dev/null 2>&1; then
	echo "error: no 'upstream' remote; run:" >&2
	echo "  git remote add upstream https://github.com/majd/ipatool.git" >&2
	exit 1
fi

git fetch --tags upstream

roots=$(git rev-list --max-parents=0 HEAD)
if [ "$(printf '%s\n' "$roots" | wc -l | tr -d ' ')" != 1 ]; then
	echo "error: expected one root commit, found: $roots" >&2
	exit 1
fi
snapshot=$roots

if git merge-base --is-ancestor "$snapshot" "$ref" 2>/dev/null; then
	echo "already on upstream history; nothing to do"
	exit 0
fi

tree=$(git rev-parse "$snapshot^{tree}")

if [ -z "$base" ]; then
	# awk reads everything (no early exit) so git log never gets SIGPIPE under pipefail.
	base=$(git log --format='%H %T' "$ref" | awk -v t="$tree" '$2 == t && !found { print $1; found = 1 }')
fi

if [ -z "$base" ]; then
	echo "error: no commit on $ref has exactly the snapshot's tree ($tree)." >&2
	echo "Closest candidates (files changed vs snapshot), newest first:" >&2
	git log --format='%H' -n 40 "$ref" | while read -r c; do
		n=$(git diff --name-only "$c" "$snapshot" | wc -l | tr -d ' ')
		printf '  %s  %4s files  %s\n' "$c" "$n" "$(git log -1 --format='%ad %s' --date=short "$c")" >&2
	done
	echo "Re-run with --base <commit> after checking the differences." >&2
	exit 1
fi

if [ "$(git rev-parse "$base^{tree}")" != "$tree" ]; then
	echo "warning: $base's tree differs from the snapshot; the first rebased" >&2
	echo "commit will also carry those differences. Diff:" >&2
	git diff --stat "$base" "$snapshot" >&2
fi

branch=$(git symbolic-ref --short HEAD)
git branch -f "$branch-pre-adopt" HEAD
echo "backup: $branch-pre-adopt -> $(git rev-parse --short HEAD)"
echo "rebasing $(git rev-list --count "$snapshot..HEAD") commit(s) from $snapshot onto upstream $base"

git rebase --onto "$base" "$snapshot" "$branch"

echo "done. merge-base with $ref: $(git merge-base HEAD "$ref")"
