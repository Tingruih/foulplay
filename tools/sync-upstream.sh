#!/usr/bin/env bash
# Merge upstream ipatool into foulplay.
#
#   tools/sync-upstream.sh [<upstream-ref>]      default: upstream/main
#
# What it does:
#   1. fetches upstream and starts `git merge --no-commit <ref>`;
#   2. deletes every merged path matching tools/upstream-dropped.txt, which
#      resolves modify/delete conflicts on features foulplay removed and
#      drops new upstream files for them;
#   3. enables git rerere so conflict resolutions in the files foulplay
#      patches are replayed automatically next time;
#   4. reports files both sides changed and any conflicts left to resolve.
# It never commits: review, build and test, then `git commit`.
# Abort at any point with `git merge --abort`.
set -euo pipefail

ref=${1:-upstream/main}
cd "$(git rev-parse --show-toplevel)"
dropped=tools/upstream-dropped.txt

if ! git diff --quiet || ! git diff --cached --quiet; then
	echo "error: commit or stash your changes first" >&2
	exit 1
fi

if [ -e "$(git rev-parse --git-path MERGE_HEAD)" ]; then
	echo "error: a merge is already in progress (git merge --abort to restart)" >&2
	exit 1
fi

patterns=()
while IFS= read -r line || [ -n "$line" ]; do
	line=${line%%#*}
	line=$(printf '%s' "$line" | tr -d '[:space:]')
	[ -n "$line" ] && patterns+=("$line")
done <"$dropped"

is_dropped() {
	local p
	for p in "${patterns[@]}"; do
		# Unquoted RHS: glob match, `*` spans `/`.
		[[ $1 == $p ]] && return 0
	done
	return 1
}

git config rerere.enabled true
git config rerere.autoupdate true

if git remote get-url upstream >/dev/null 2>&1; then
	git fetch --tags upstream
fi

base=$(git merge-base HEAD "$ref" || true)
if [ -z "$base" ]; then
	echo "error: no common history with $ref; run tools/adopt-upstream-history.sh first" >&2
	exit 1
fi

if git merge-base --is-ancestor "$ref" HEAD; then
	echo "already up to date with $ref"
	exit 0
fi

echo "merging $ref ($(git rev-parse --short "$ref")) into $(git symbolic-ref --short HEAD), base $(git rev-parse --short "$base")"
git merge --no-ff --no-commit "$ref" || true

removed=()
while IFS= read -r -d '' path; do
	if is_dropped "$path"; then
		git rm -q -f --ignore-unmatch -- "$path"
		removed+=("$path")
	fi
done < <(git ls-files -z --cached | sort -zu)

if [ ${#removed[@]} -gt 0 ]; then
	echo
	echo "dropped (foulplay removed these features):"
	printf '  %s\n' "${removed[@]}"
fi

ours=$(git diff --name-only "$base" HEAD)
theirs=$(git diff --name-only "$base" "$ref")
both=""
while IFS= read -r path; do
	[ -n "$path" ] && ! is_dropped "$path" && both+="$path"$'\n'
done < <(comm -12 <(printf '%s\n' "$ours" | sort -u) <(printf '%s\n' "$theirs" | sort -u))
both=${both%$'\n'}
if [ -n "$both" ]; then
	echo
	echo "changed on both sides (check the merge result even if it auto-merged):"
	printf '%s\n' "$both" | sed 's/^/  /'
fi

if printf '%s\n' "$theirs" | grep -qx 'go.mod'; then
	echo
	echo "note: upstream changed go.mod; run 'go mod tidy' so dropped dependencies stay out."
fi

conflicts=$(git diff --name-only --diff-filter=U)
echo
if [ -n "$conflicts" ]; then
	echo "conflicts to resolve, then 'git add' them:"
	printf '%s\n' "$conflicts" | sed 's/^/  /'
	echo "after that: build, vet, test, then 'git commit'"
	exit 2
fi

echo "no conflicts left. Next: go mod tidy && go vet ./... && go test ./... && git commit"
