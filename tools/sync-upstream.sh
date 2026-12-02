#!/usr/bin/env bash
# Merge upstream ipatool into foulplay without bringing back removed features
# or silently losing foulplay's own changes.
#
# Usage:
#   tools/sync-upstream.sh [--no-fetch] [<upstream-ref>]   merge (default ref: upstream/main)
#   tools/sync-upstream.sh --check [--accept <file>]...    re-run all checks
#
# --accept <file>: after reviewing <file>, accept that the merge changed lines
# foulplay added or removed there (e.g. upstream's new code is adopted on a
# line foulplay had edited). It only skips the line-by-line check (b) for that
# file; the invariants (a) still apply to it.
#
# Merge mode:
#   1. checks preconditions (clean tree, on a branch, no merge in progress,
#      shared history with upstream, ref exists);
#   2. fetches upstream (skip with --no-fetch) and runs
#      `git merge --no-ff --no-commit <ref>`;
#   3. deletes every path matching tools/upstream-dropped.txt, which resolves
#      modify/delete conflicts on removed features and drops new upstream
#      files for them (new ones are listed separately for review);
#   4. runs the checks below and reports conflicts.
# It never commits. Abort at any time with `git merge --abort`.
#
# --check (also run automatically after merging):
#   a. invariants in tools/foulplay-invariants.sh: removed features must not
#      reappear inside kept files, foulplay logic must still be present;
#   b. during a merge: for every file both sides changed, each line foulplay
#      added must still be there and each line foulplay removed must not have
#      come back (compared with HEAD, i.e. before the merge).
#   Outside a merge only (a) runs, so CI can use it.
#
# git rerere is enabled so conflict resolutions are remembered, but
# rerere.autoupdate is off: a replayed resolution is written to the file and
# still has to be reviewed and `git add`-ed by hand.
#
# Exit codes:
#   0  merged cleanly (or already up to date) and all checks passed
#   1  usage error or a precondition failed; nothing was changed
#   2  merge in progress with unresolved conflicts
#   3  a check failed: removed code came back or foulplay changes were lost
#   4  git failed unexpectedly; see the message, then `git merge --abort`
set -euo pipefail

die() {
	local code=$1
	shift
	printf 'error: %s\n' "$1" >&2
	shift
	[ $# -gt 0 ] && printf '       %s\n' "$@" >&2
	exit "$code"
}

on_unexpected_error() {
	local status=$? line=$1 command=$2
	trap - ERR
	printf '\nerror: unexpected failure (exit %s) at %s line %s:\n  %s\n' \
		"$status" "${BASH_SOURCE[0]}" "$line" "$command" >&2
	if [ -e "$(git rev-parse --git-path MERGE_HEAD 2>/dev/null)" ]; then
		printf 'A merge is in progress. Inspect it with `git status`, or undo it with `git merge --abort`.\n' >&2
	fi
	exit 4
}
trap 'on_unexpected_error "$LINENO" "$BASH_COMMAND"' ERR

usage() {
	sed -n '5,7p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 1
}

# --- arguments ----------------------------------------------------------------

mode=merge
fetch=1
ref=upstream/main
ref_given=0
accepted=()
while [ $# -gt 0 ]; do
	case $1 in
	--check) mode=check ;;
	--no-fetch) fetch=0 ;;
	--accept)
		[ $# -ge 2 ] || die 1 "--accept needs a file path"
		accepted+=("$2")
		shift
		;;
	-h | --help) usage ;;
	-*) printf 'error: unknown option %s\n' "$1" >&2 && usage ;;
	*)
		[ $ref_given = 1 ] && die 1 "only one upstream ref may be given (got '$ref' and '$1')"
		ref=$1
		ref_given=1
		;;
	esac
	shift
done

if [ ${#accepted[@]} -gt 0 ] && [ "$mode" != check ]; then
	die 1 "--accept is only valid with --check (review the merge first, then accept files)"
fi

command -v git >/dev/null || die 1 "git is not installed"
root=$(git rev-parse --show-toplevel 2>/dev/null) || die 1 "not inside a git repository"
cd "$root"

dropped_file=tools/upstream-dropped.txt
invariants_file=tools/foulplay-invariants.sh
[ -f "$dropped_file" ] || die 1 "$dropped_file is missing; it lists the paths foulplay removed"
[ -f "$invariants_file" ] || die 1 "$invariants_file is missing; it holds the post-merge checks"

merge_head_path=$(git rev-parse --git-path MERGE_HEAD)

# --- dropped paths ------------------------------------------------------------

patterns=()
while IFS= read -r line || [ -n "$line" ]; do
	line=${line%%#*}
	line=$(printf '%s' "$line" | tr -d '[:space:]')
	[ -n "$line" ] && patterns+=("$line")
done <"$dropped_file"
[ ${#patterns[@]} -gt 0 ] || die 1 "$dropped_file has no patterns"

is_dropped() {
	local p
	for p in "${patterns[@]}"; do
		# Unquoted right-hand side: glob match where `*` also spans `/`.
		[[ $1 == $p ]] && return 0
	done
	return 1
}

# --- checks -------------------------------------------------------------------

failures=0

report_failure() {
	failures=$((failures + 1))
	printf '\n[FAIL %d] %s\n' "$failures" "$1"
	shift
	local detail
	for detail in "$@"; do
		printf '    %s\n' "$detail"
	done
}

# Files with unresolved conflicts contain both sides between conflict
# markers, so invariants are not evaluated on them until they are resolved
# (finish_checks still reports them as conflicts, and `--check` re-runs).
conflicted=()
load_conflicted() {
	conflicted=()
	local f
	while IFS= read -r f; do
		[ -n "$f" ] && conflicted+=("$f")
	done < <(git diff --name-only --diff-filter=U)
}

is_conflicted() {
	local f
	for f in "${conflicted[@]+"${conflicted[@]}"}"; do
		[ "$f" = "$1" ] && return 0
	done
	return 1
}

# forbid <pathspec...> -- <ERE> -- <message>
forbid() {
	local specs=() regex message hits status f
	while [ "$1" != -- ]; do
		specs+=("$1")
		shift
	done
	regex=$2
	message=$4
	for f in "${conflicted[@]+"${conflicted[@]}"}"; do
		specs+=(":(exclude)$f")
	done
	# git grep: 0 = match, 1 = no match, anything else = real error.
	if hits=$(git grep -n -I -E -e "$regex" -- "${specs[@]}" 2>&1); then
		status=0
	else
		status=$?
	fi
	if [ "$status" -gt 1 ]; then
		report_failure "could not evaluate rule (git grep exit $status): $message" "$hits"
		return
	fi
	[ "$status" = 1 ] && hits=""
	if [ -n "$hits" ]; then
		local lines=()
		while IFS= read -r l; do lines+=("$l"); done <<<"$hits"
		report_failure "$message" "pattern: $regex" "${lines[@]}"
	fi
}

# require <file> -- <fixed string> -- <message>
require() {
	local file=$1 needle=$3 message=$5
	if is_conflicted "$file"; then
		return
	elif [ ! -f "$file" ]; then
		report_failure "$message" "file is missing: $file"
	elif ! grep -qF -- "$needle" "$file"; then
		report_failure "$message" "$file no longer contains: $needle"
	fi
}

# require_match <file> -- <ERE> -- <message>
require_match() {
	local file=$1 regex=$3 message=$5
	if is_conflicted "$file"; then
		return
	elif [ ! -f "$file" ]; then
		report_failure "$message" "file is missing: $file"
	elif ! grep -qE -- "$regex" "$file"; then
		report_failure "$message" "$file has no line matching: $regex"
	fi
}

is_accepted() {
	local a
	for a in "${accepted[@]+"${accepted[@]}"}"; do
		[ "$a" = "$1" ] && return 0
	done
	return 1
}

run_invariants() {
	load_conflicted
	echo
	echo "checking foulplay invariants ($invariants_file)..."
	if [ ${#conflicted[@]} -gt 0 ]; then
		echo "  (not checked until resolved: ${conflicted[*]})"
	fi
	# shellcheck source=foulplay-invariants.sh
	. "$invariants_file"
}

# A line is worth tracking if it is more than brackets and short keywords.
significant() {
	local t
	t=$(printf '%s' "$1" | tr -d '[:space:]')
	[ ${#t} -ge 8 ] && [[ ! $t =~ ^[][(){},\;]*$ ]]
}

count_line() { # <needle> <file-content>
	printf '%s\n' "$2" | grep -cxF -- "$1" || true
}

check_preserved() {
	local file=$1 ours_diff head_text merged_text line text h m
	ours_diff=$(git diff -U0 --no-color "$base" HEAD -- "$file")
	head_text=$(git show "HEAD:$file" 2>/dev/null || true)
	merged_text=$(cat "$file")
	local lost=() revived=()
	while IFS= read -r line; do
		case $line in
		+++* | ---*) continue ;;
		+*)
			text=${line#+}
			significant "$text" || continue
			h=$(count_line "$text" "$head_text")
			m=$(count_line "$text" "$merged_text")
			[ "$m" -lt "$h" ] && lost+=("- lost:    $text")
			;;
		-*)
			text=${line#-}
			significant "$text" || continue
			h=$(count_line "$text" "$head_text")
			m=$(count_line "$text" "$merged_text")
			[ "$m" -gt "$h" ] && revived+=("- revived: $text")
			;;
		esac
	done <<<"$ours_diff"
	if [ ${#lost[@]} -gt 0 ] || [ ${#revived[@]} -gt 0 ]; then
		report_failure "$file: the merge changed lines foulplay itself added or removed. Compare with 'git diff HEAD -- $file' and restore foulplay's version. If the change is intended after review, re-run: tools/sync-upstream.sh --check --accept $file" \
			"${lost[@]+"${lost[@]}"}" "${revived[@]+"${revived[@]}"}"
	fi
}

run_preservation() {
	local merge_ref=$1 file overlap=()
	local ours theirs
	ours=$(git diff --name-only "$base" HEAD)
	theirs=$(git diff --name-only "$base" "$merge_ref")
	while IFS= read -r file; do
		[ -z "$file" ] && continue
		is_dropped "$file" && continue
		overlap+=("$file")
	done < <(comm -12 <(printf '%s\n' "$ours" | sort -u) <(printf '%s\n' "$theirs" | sort -u))

	[ ${#overlap[@]} -eq 0 ] && return 0
	echo
	echo "files changed by both foulplay and upstream (review each one):"
	printf '  %s\n' "${overlap[@]}"
	echo
	echo "checking that foulplay's own changes survived the merge..."
	for file in "${overlap[@]}"; do
		if git diff --name-only --diff-filter=U | grep -qxF -- "$file"; then
			echo "  skip (still conflicted): $file"
			continue
		fi
		if [ ! -f "$file" ]; then
			report_failure "$file: foulplay changed this file but it is gone after the merge (upstream deleted or renamed it). Port foulplay's change to the new location." \
				"foulplay's change: git diff $base HEAD -- $file"
			continue
		fi
		if is_accepted "$file"; then
			echo "  accepted after review (line check skipped, invariants still apply): $file"
			continue
		fi
		check_preserved "$file"
	done
}

finish_checks() {
	local in_merge=$1
	local conflicts
	conflicts=$(git diff --name-only --diff-filter=U)

	if [ "$in_merge" = 1 ]; then
		# rerere may have written a remembered resolution into a still-unmerged file.
		local rerere_done=() f
		while IFS= read -r f; do
			[ -z "$f" ] && continue
			grep -qE '^(<<<<<<<|>>>>>>>) ' "$f" 2>/dev/null || rerere_done+=("$f")
		done <<<"$conflicts"
		if [ ${#rerere_done[@]} -gt 0 ]; then
			echo
			echo "git rerere replayed an earlier resolution into these files; review them, then 'git add':"
			printf '  %s\n' "${rerere_done[@]}"
		fi
	fi

	if [ "$failures" -gt 0 ]; then
		echo
		echo "$failures check(s) failed. Fix them, then run: tools/sync-upstream.sh --check"
		[ "$in_merge" = 1 ] && echo "To give up on this merge: git merge --abort"
		exit 3
	fi

	if [ -n "$conflicts" ]; then
		echo
		echo "conflicts to resolve (keep foulplay's behaviour; see tools/foulplay-invariants.sh):"
		printf '%s\n' "$conflicts" | sed 's/^/  /'
		echo "after resolving: git add <files> && tools/sync-upstream.sh --check"
		exit 2
	fi

	echo
	if [ "$in_merge" = 1 ]; then
		echo "all checks passed. Next: go mod tidy && go vet ./... && go test ./..., then 'git commit'."
	else
		echo "all checks passed."
	fi
	exit 0
}

# --- --check ------------------------------------------------------------------

if [ "$mode" = check ]; then
	in_merge=0
	if [ -e "$merge_head_path" ]; then
		in_merge=1
		merge_ref=$(git rev-parse MERGE_HEAD)
		base=$(git merge-base HEAD "$merge_ref") || die 4 "cannot compute the merge base of HEAD and MERGE_HEAD"
		run_preservation "$merge_ref"
	fi
	run_invariants
	finish_checks "$in_merge"
fi

# --- merge preconditions --------------------------------------------------------

[ -e "$merge_head_path" ] && die 1 "a merge is already in progress." \
	"Finish it (resolve, 'tools/sync-upstream.sh --check', 'git commit') or undo it with 'git merge --abort'."

branch=$(git symbolic-ref --short -q HEAD) || die 1 "HEAD is detached; check out the foulplay branch first (e.g. 'git switch main')."

if ! git diff --quiet || ! git diff --cached --quiet; then
	die 1 "the working tree has uncommitted changes; commit or stash them first ('git status' lists them)."
fi

if [ $fetch = 1 ]; then
	if git remote get-url upstream >/dev/null 2>&1; then
		echo "fetching upstream..."
		git fetch --tags upstream ||
			die 1 "'git fetch upstream' failed (network or remote problem). Fix it, or re-run with --no-fetch to merge what is already fetched."
	else
		die 1 "no 'upstream' remote. Add it with:" \
			"  git remote add upstream https://github.com/majd/ipatool.git" \
			"or re-run with --no-fetch to merge a local ref."
	fi
fi

git rev-parse --verify -q "$ref^{commit}" >/dev/null ||
	die 1 "'$ref' is not a commit. Use a fetched branch or tag such as upstream/main or v2.9.0 ('git tag -l', 'git branch -r')."

base=$(git merge-base HEAD "$ref") ||
	die 1 "HEAD and '$ref' share no history. Run tools/adopt-upstream-history.sh once to rebase foulplay onto upstream."

if git merge-base --is-ancestor "$ref" HEAD; then
	echo "already up to date with $ref ($(git rev-parse --short "$ref"))."
	run_invariants
	finish_checks 0
fi

git config rerere.enabled true
git config rerere.autoupdate false

# --- merge --------------------------------------------------------------------

echo "merging $ref ($(git rev-parse --short "$ref")) into $branch; merge base $(git rev-parse --short "$base")"
# Inside `if` so a non-zero exit (normal when there are conflicts) does not
# trigger the ERR trap; the outcome is judged by MERGE_HEAD below.
if merge_output=$(git merge --no-ff --no-commit "$ref" 2>&1); then
	merge_status=0
else
	merge_status=$?
fi
printf '%s\n' "$merge_output"

if [ ! -e "$merge_head_path" ]; then
	# git refused to start the merge (e.g. untracked files in the way).
	die 4 "git merge did not start (exit $merge_status); the repository is unchanged. See git's message above." \
		"Common cause: untracked files that upstream also adds. Move them away and run the script again."
fi

# Files that only exist on the upstream side, to flag new ones we delete.
new_upstream_files=$(git diff --name-only --diff-filter=A "$base" "$ref")

removed_existing=()
removed_new=()
while IFS= read -r -d '' path; do
	is_dropped "$path" || continue
	git rm -q -f --ignore-unmatch -- "$path" ||
		die 4 "could not remove dropped path '$path' from the merge"
	if printf '%s\n' "$new_upstream_files" | grep -qxF -- "$path"; then
		removed_new+=("$path")
	else
		removed_existing+=("$path")
	fi
done < <(git ls-files -z --cached | sort -zu)

if [ ${#removed_existing[@]} -gt 0 ]; then
	echo
	echo "kept deleted (upstream changed files of features foulplay removed):"
	printf '  %s\n' "${removed_existing[@]}"
fi
if [ ${#removed_new[@]} -gt 0 ]; then
	echo
	echo "NEW upstream files deleted by tools/upstream-dropped.txt. Confirm each belongs to a removed feature;"
	echo "if not, restore it with 'git checkout $ref -- <file>' and narrow the pattern:"
	printf '  %s\n' "${removed_new[@]}"
fi

if git diff --name-only "$base" "$ref" | grep -qxF go.mod; then
	echo
	echo "note: upstream changed go.mod; run 'go mod tidy' so dependencies of removed features stay out."
fi

run_preservation "$ref"
run_invariants
finish_checks 1
