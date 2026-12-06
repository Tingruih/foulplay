#!/usr/bin/env bash
# Merge upstream ipatool into foulplay without bringing back removed features
# or losing foulplay's own changes.
#
#   tools/sync-upstream.sh [--no-fetch] [<upstream-ref>]
#       Rewrite upstream into the upstream-rewritten branch, then merge that
#       into the current branch with --no-commit, and run every check below.
#       It never commits; undo with `git merge --abort`.
#
#   tools/sync-upstream.sh --setup [--no-fetch] [<upstream-ref>]
#       One-time initialisation: creates upstream-rewritten at the current
#       upstream ref and records it as already merged into main with
#       `git merge -s ours`.  Run this once after forking, before the first
#       regular sync.
#
#   tools/sync-upstream.sh --check [--accept <file>]...
#       Re-run the checks, e.g. after resolving conflicts. Outside a merge only
#       the rules run (no Go, no upstream remote needed); CI uses this.
#
# How import-path conflicts are avoided
#   foulplay uses a different Go module path (github.com/Tingruih/foulplay)
#   than upstream (github.com/majd/ipatool/v2).  Instead of merging
#   upstream/main directly, the script first rewrites every upstream commit
#   onto a local branch called upstream-rewritten: it replaces the module
#   path, deletes files that always conflict (README, resources, .github/
#   workflows, removed features), and renames LICENSE → LICENSE-ipatool.
#   Because the merge base already has the new module path, git sees only real
#   semantic differences during the merge and never produces spurious import
#   conflicts.
#
# What the merge guarantees:
#   Removed code stays removed
#     - every file foulplay deleted (exists at the merge base, not in HEAD) is
#       deleted again if upstream touched it, and so is any file upstream
#       renamed it to; nothing has to be listed for this;
#     - new upstream files matching DROP_PATTERNS are deleted;
#     - FORBID rules catch removed code coming back inside files we keep;
#     - in files both sides changed, lines foulplay removed must not return.
#   foulplay's changes survive
#     - in files both sides changed, lines foulplay added must still be there
#       (also followed through upstream renames);
#     - REQUIRE rules pin key foulplay logic;
#     - go mod tidy -diff, go generate, build, vet and test must pass. The unit
#       tests cover relogin, the state directory and the password handling.
#
# --accept <file>: after reviewing <file>, accept that the merge changed lines
# foulplay added or removed there. It only skips the line check for that file;
# the rules and the Go checks still apply.
#
# Exit codes:
#   0  merged (or up to date) and every check passed
#   1  usage error or failed precondition; the repository was not changed
#   2  merge in progress with unresolved conflicts
#   3  a foulplay check failed (removed code is back or foulplay code is lost)
#   4  go mod tidy / generate / build / vet / test failed
#   5  git failed unexpectedly (message says what to do)

# =============================================================================
# RULES: the only part to edit. Add to it whenever foulplay removes a feature
# or changes an upstream file.
# =============================================================================

# Files of removed features that upstream may ADD later. Files that already
# existed are handled without being listed here. Bash globs where `*` also
# matches `/`. Keep them narrow: every match is deleted from the merge.
DROP_PATTERNS=(
	# list-purchases
	'cmd/purchases*.go'
	'pkg/appstore/appstore_owned_apps*.go'
	# get-version-metadata and the code only it used
	'cmd/get_version_metadata*.go'
	'pkg/appstore/appstore_get_version_metadata*.go'
	'pkg/appstore/appstore_partial_zip*.go'
	'pkg/appstore/appstore_macos_version_metadata*.go'
	'pkg/appstore/appstore_macos_preflight_metadata*.go'
	# MCP server
	'cmd/mcp*.go'
	# Windows (Go only builds *_windows*.go for GOOS=windows)
	'*_windows.go'
	'*_windows_*.go'
	'internal/sap/unicorn/archive_tar_zstd*.go'
	'internal/sap/unicorn/archive_7z*.go'
	'internal/sap/unicorn/runtime_patch*.go'
	# iOS CLI build, limited to the packages that had it so a file about iOS
	# apps elsewhere (e.g. pkg/appstore) is never dropped by accident
	'cmd/*_ios.go'
	'cmd/*_ios_test.go'
	'internal/sap/unicorn/*_ios.go'
	'internal/sap/unicorn/*_ios_test.go'
	'pkg/util/machine/*_ios.go'
	'pkg/util/machine/*_ios_test.go'
	'tools/build-ios.sh'
	'tools/patches/*'
	'resources/ios-entitlements.plist'
)

# Files deleted from upstream-rewritten so they never reach main as conflicts.
# - README.md and resources/: foulplay has its own versions.
# - .github/FUNDING.yml: foulplay dropped it.
# - .github/workflows/: foulplay's workflows are completely different; they are
#   never merged from upstream. Owned entirely by foulplay.
# Bash globs (same semantics as DROP_PATTERNS, * spans /).
REWRITE_DELETE=(
	'README.md'
	'resources/demo.gif'
	'resources/settings-2fa.png'
	'.github/FUNDING.yml'
	'.github/workflows'
)

# Module path rewrite applied to every upstream-rewritten commit.
OLD_MODULE='github.com/majd/ipatool/v2'
NEW_MODULE='github.com/Tingruih/foulplay'

# Local branch that holds the rewritten upstream history.
REWRITTEN_BRANCH='upstream-rewritten'

#   forbid     <ERE> <message> <pathspec>...   fail if any tracked file matches
#   require    <file> <fixed string> <message> fail if <file> lacks the string
#   require_re <file> <ERE> <message>          same, with a regular expression
#   gofmt_clean <message>                      fail if any tracked .go file is not gofmt-formatted
rules() {
	# --- removed commands and APIs --------------------------------------------
	forbid 'mcpCmd\(|listPurchasesCmd\(|getVersionMetadataCmd\(|Name\(\) == "mcp"' \
		"a removed command is wired up again (mcp / list-purchases / get-version-metadata). Delete the AddCommand call or special case upstream re-added." \
		'*.go'
	forbid '[Oo]wnedApps|[Gg]etVersionMetadata' \
		"code uses a removed App Store API (OwnedApps / GetVersionMetadata). Upstream code now depends on a feature foulplay deleted: drop or rewrite that code, do not restore the feature." \
		'*.go'
	forbid 'modelcontextprotocol/go-sdk|bodgit/sevenzip' \
		"a dependency of a removed feature is back (MCP SDK / 7z for Windows). Remove the code importing it, then run 'go mod tidy'." \
		'*.go' 'go.mod'

	# --- Windows and the iOS CLI ------------------------------------------------
	forbid '"windows/|archiveSevenZip|archiveTarZstd' \
		"Windows unicorn runtime code is back. foulplay ships macOS and Linux only; remove the Windows artifact/archive code." \
		'internal/sap/unicorn/*.go' ':(exclude)*_test.go'
	forbid '^//go:build.*windows' \
		"a build constraint mentions windows. Drop the windows part of the constraint (or the file; new files are covered by DROP_PATTERNS)." \
		'*.go'
	forbid 'HOMEDRIVE|HOMEPATH' \
		"Windows home-directory handling is back. foulplay uses \$HOME only." \
		'pkg/util/machine/*.go' ':(exclude)*_test.go'
	# .github/workflows/ is owned entirely by foulplay (deleted from
	# upstream-rewritten), so no upstream CI conflict ever reaches main.
	# The check below guards against windows/ios accidentally re-entering our
	# own workflow files.
	forbid '[Ww]indows|build-ios|ios-arm64' \
		"foulplay's own CI builds Windows or the iOS CLI. Remove those jobs/steps from .github/workflows/." \
		'.github/workflows/*'

	# --- everything persisted lives in ~/.foulplay -------------------------------
	forbid 'XDG_STATE_HOME|XDG_DATA_HOME|"\.ipatool"' \
		"upstream state-directory logic is back (XDG override or ~/.ipatool). Keep cmd/state_directory.go on fphome (~/.foulplay/state)." \
		'*.go' ':(exclude)*_test.go'
	forbid 'os\.UserCacheDir\(|os\.UserConfigDir\(' \
		"code writes to the OS cache/config directory. Use fphome.Cache(...) so caches stay in ~/.foulplay/cache." \
		'*.go' ':(exclude)*_test.go'
	forbid 'ipatool-auth\.service' \
		"keyring service name is ipatool's again; foulplay uses foulplay-auth.service so it never shares ipatool's credentials." \
		'*.go' ':(exclude)*_test.go'
	require internal/fphome/fphome.go 'DirectoryName = ".foulplay"' \
		"fphome no longer pins the root to ~/.foulplay."
	require cmd/state_directory.go 'filepath.Join(homeDirectory, fphome.DirectoryName, StateDirectoryName)' \
		"session state no longer goes to ~/.foulplay/state (cmd/state_directory.go was overwritten)."
	require internal/sap/assets/assets.go 'fphome.Cache("sap", assetCacheDirectory)' \
		"the Apple framework cache no longer goes to ~/.foulplay/cache/sap (cacheDirectory in assets.go was overwritten)."
	require internal/sap/unicorn/cache_runtime.go 'fphome.Cache("unicorn", unicornVersion)' \
		"the unicorn cache no longer goes to ~/.foulplay/cache/unicorn (cache_runtime.go was overwritten)."
	require cmd/constants.go 'KeychainServiceName = "foulplay-auth.service"' \
		"the keyring service name is no longer foulplay-auth.service."

	# --- the Apple ID password is never persisted ---------------------------------
	require pkg/appstore/appstore_login.go 'stored.Password = ""' \
		"login persists the account without clearing the password. Restore the 'stored := acc; stored.Password = \"\"' block before json.Marshal."
	require_re pkg/appstore/appstore_login.go 'json\.Marshal[A-Za-z]*\(stored[,)]' \
		"login no longer marshals the password-free copy 'stored'."
	forbid 'json\.Marshal[A-Za-z]*\(acc[,)]' \
		"login marshals 'acc', which still holds the password, instead of the password-free copy 'stored'." \
		'pkg/appstore/appstore_login.go'
	forbid 'Password: +acc\.Password' \
		"a command re-authenticates with acc.Password directly. Use relogin() from cmd/relogin.go so an expired session asks for 'auth login'." \
		'cmd/*.go' ':(exclude)*_test.go' ':(exclude)cmd/relogin.go'
	require cmd/relogin.go 'return appstore.Account{}, errSessionExpired' \
		"relogin() no longer refuses to sign in without an in-memory password."
	require cmd/download.go 'relogin(store, acc)' \
		"download no longer refreshes the session through relogin()."
	require cmd/purchase.go 'relogin(store, acc)' \
		"purchase no longer refreshes the session through relogin()."
	require cmd/list_versions.go 'relogin(dependencies.AppStore, acc)' \
		"list-versions no longer refreshes the session through relogin()."

	# --- formatting (CI lint runs gofmt) ------------------------------------------
	gofmt_clean "Go files are not gofmt-formatted, often import order after the module-path rewrite. Run 'gofmt -w' on the files listed."

	# --- foulplay commands registered in upstream's cmd/root.go -------------------
	require cmd/root.go 'cmd.AddCommand(decryptCmd())' \
		"the decrypt command is no longer registered (cmd/root.go was overwritten). Re-add cmd.AddCommand(decryptCmd()) in rootCmd()."
}

# =============================================================================
# Implementation. Written for bash 3.2 (macOS /bin/bash): no mapfile, no
# associative arrays, empty arrays expanded as ${a[@]+"${a[@]}"}.
# =============================================================================

set -Eeuo pipefail
main_pid=$$

on_unexpected_error() {
	local status=$? line=$1 command=$2
	# set -E also runs this trap inside $(...) subshells, even where the caller
	# handles the failure (`if x=$(...)`, `x=$(...) || ...`). There it only
	# passes the status on and the main shell decides. ($$ is the main shell's
	# PID everywhere; bash 3.2 has no BASHPID, so ask a child for its parent.)
	if [ "$(exec sh -c 'echo $PPID')" != "$main_pid" ]; then exit "$status"; fi
	trap - ERR
	printf '\nerror: unexpected failure (exit %s) at %s line %s:\n         %s\n' \
		"$status" "${BASH_SOURCE[0]}" "$line" "$command" >&2
	if [ -n "${merge_head_path:-}" ] && [ -e "$merge_head_path" ]; then
		printf '       A merge is in progress. Inspect it with `git status`, or undo it with `git merge --abort`.\n' >&2
	else
		printf '       No merge is in progress.\n' >&2
	fi
	exit 5
}
trap 'on_unexpected_error "$LINENO" "$BASH_COMMAND"' ERR

die() { # <exit code> <message> [detail line]...
	local code=$1 detail
	shift
	printf '\nerror: %s\n' "$1" >&2
	shift
	for detail in "$@"; do printf '       %s\n' "$detail" >&2; done
	exit "$code"
}

usage() {
	cat >&2 <<-'EOF'
		usage: tools/sync-upstream.sh [--no-fetch] [<upstream-ref>]
		       tools/sync-upstream.sh --setup [--no-fetch] [<upstream-ref>]
		       tools/sync-upstream.sh --check [--accept <file>]...
		See the comment at the top of tools/sync-upstream.sh for details.
	EOF
	exit 1
}

# rewrite_upstream <upstream-commit>
#   Builds (or rebuilds) the upstream-rewritten branch to incorporate
#   <upstream-commit>.  The resulting commit has the same tree as upstream
#   but with module paths rewritten, conflicting files deleted, and
#   LICENSE renamed to LICENSE-ipatool.
#   Parents: [previous upstream-rewritten HEAD (if any), <upstream-commit>].
#   Prints the new commit hash on stdout.
rewrite_upstream() {
	local upstream_commit="$1"
	local tmpwt
	tmpwt=$(mktemp -d)

	# Isolate the work in a detached worktree so the main checkout is untouched.
	git worktree add --detach --quiet "$tmpwt" "$upstream_commit"

	(
		cd "$tmpwt"

		# 1. Delete files that always conflict with foulplay's own versions.
		local d
		for d in "${REWRITE_DELETE[@]}"; do
			git rm -qrf --ignore-unmatch -- "$d" 2>/dev/null || true
		done

		# 2. Drop removed features (same list as the merge-time DROP_PATTERNS).
		local p f tracked
		tracked=$(git ls-files)
		for p in "${DROP_PATTERNS[@]}"; do
			while IFS= read -r f; do
				# shellcheck disable=SC2053
				if [[ $f == $p ]]; then
					git rm -qf --ignore-unmatch -- "$f" 2>/dev/null || true
				fi
			done <<<"$tracked"
		done

		# 3. LICENSE → LICENSE-ipatool (upstream's MIT; foulplay's GPLv3 is ours).
		if git ls-files --error-unmatch -- LICENSE >/dev/null 2>&1 &&
			! git ls-files --error-unmatch -- LICENSE-ipatool >/dev/null 2>&1; then
			git mv LICENSE LICENSE-ipatool
		fi

		# 4. Rewrite the Go module path everywhere.
		if [ -f go.mod ]; then
			perl -pi -e "s|\Q$OLD_MODULE\E|$NEW_MODULE|g" go.mod
		fi
		while IFS= read -r f; do
			[ -f "$f" ] && perl -pi -e "s|\Q$OLD_MODULE\E|$NEW_MODULE|g" "$f"
		done < <(git ls-files -- '*.go')

		# 5. gofmt: import-block order may change after the path rewrite.
		command -v gofmt >/dev/null 2>&1 &&
			while IFS= read -r f; do
				[ -f "$f" ] && gofmt -w "$f"
			done < <(git ls-files -- '*.go')

		git add -A
	)

	local tree
	tree=$(cd "$tmpwt" && git write-tree)

	local upstream_short parents new_commit msg
	upstream_short=$(git rev-parse --short "$upstream_commit")
	msg="rewrite: upstream $upstream_short → $NEW_MODULE"

	if git rev-parse --verify -q "$REWRITTEN_BRANCH" >/dev/null 2>&1; then
		# shellcheck disable=SC2046  # word-split intentional for -p args
		new_commit=$(git commit-tree "$tree" \
			-p "$(git rev-parse "$REWRITTEN_BRANCH")" \
			-p "$upstream_commit" \
			-m "$msg")
	else
		new_commit=$(git commit-tree "$tree" -p "$upstream_commit" -m "$msg")
	fi

	git branch -f "$REWRITTEN_BRANCH" "$new_commit"
	git worktree remove --force "$tmpwt" 2>/dev/null || true
	rm -rf "$tmpwt" 2>/dev/null || true
	printf '%s\n' "$new_commit"
}

section() { printf '\n==> %s\n' "$1"; }

in_array() { # <needle> <element>...
	local needle=$1 e
	shift
	for e in "$@"; do
		if [ "$e" = "$needle" ]; then return 0; fi
	done
	return 1
}

matches_drop_pattern() {
	local p
	for p in "${DROP_PATTERNS[@]}"; do
		# Unquoted right-hand side: glob match where `*` also spans `/`.
		# shellcheck disable=SC2053
		if [[ $1 == $p ]]; then return 0; fi
	done
	return 1
}

# git_capture <variable> <description> <git args>...: store git's stdout in
# <variable>. If git fails, exit 5 with git's own message, so a failed query is
# never mistaken for "no files". (No $(...) here: die must exit the script.)
git_capture() {
	local __var=$1 __what=$2 __out
	shift 2
	# git's stderr goes straight to the terminal, so its message is shown and
	# never mixed into the captured file list.
	if ! __out=$(git "$@"); then
		die 5 "could not $__what: 'git $*' failed (git's message is above)."
	fi
	printf -v "$__var" '%s' "$__out"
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
	--setup) mode=setup ;;
	--no-fetch) fetch=0 ;;
	--accept)
		if [ $# -lt 2 ] || [ -z "$2" ]; then die 1 "--accept needs a file path (relative to the repository root)"; fi
		accepted+=("$2")
		shift
		;;
	-h | --help) usage ;;
	-*) printf 'error: unknown option %s\n' "$1" >&2 && usage ;;
	*)
		if [ $ref_given = 1 ]; then die 1 "only one upstream ref may be given (got '$ref' and '$1')"; fi
		ref=$1
		ref_given=1
		;;
	esac
	shift
done

if [ "$mode" = check ]; then
	if [ $fetch = 0 ] || [ $ref_given = 1 ]; then
		die 1 "--check takes no ref and no --no-fetch: during a merge it checks the ref being merged (MERGE_HEAD)."
	fi
elif [ "$mode" = setup ]; then
	if [ ${#accepted[@]} -gt 0 ]; then
		die 1 "--accept is only valid with --check."
	fi
elif [ ${#accepted[@]} -gt 0 ]; then
	die 1 "--accept is only valid with --check: review the merge result first, then accept files."
fi

command -v git >/dev/null 2>&1 || die 1 "git is not installed or not on PATH."
root=$(git rev-parse --show-toplevel 2>/dev/null) ||
	die 1 "not inside a git repository." "Run this from the foulplay checkout: tools/sync-upstream.sh"
cd "$root"
merge_head_path=$(git rev-parse --git-path MERGE_HEAD)

# --- checks ---------------------------------------------------------------------

failures=0
go_failed=0
conflicted=()

fail() { # <message> [detail line]...
	local detail
	failures=$((failures + 1))
	printf '\n  [FAIL %d] %s\n' "$failures" "$1"
	shift
	for detail in "$@"; do printf '      %s\n' "$detail"; done
}

load_conflicted() {
	local list f
	git_capture list "list conflicted files" diff --name-only --diff-filter=U
	conflicted=()
	while IFS= read -r f; do
		if [ -n "$f" ]; then conflicted+=("$f"); fi
	done <<<"$list"
}

is_conflicted() { in_array "$1" ${conflicted[@]+"${conflicted[@]}"}; }

forbid() { # <ERE> <message> <pathspec>...
	local regex=$1 message=$2 specs f hits status lines l
	shift 2
	specs=("$@")
	# Conflicted files hold both sides between markers; check them once resolved.
	for f in ${conflicted[@]+"${conflicted[@]}"}; do specs+=(":(exclude)$f"); done
	if hits=$(git grep -n -I -E -e "$regex" -- "${specs[@]}" 2>&1); then status=0; else status=$?; fi
	case $status in
	0)
		lines=()
		while IFS= read -r l; do lines+=("$l"); done <<<"$hits"
		fail "$message" "rule: forbid /$regex/ in ${*}" "${lines[@]}"
		;;
	1) ;;
	*) fail "a forbid rule could not run (git grep exit $status); fix its regex or pathspec in rules()." \
		"rule: forbid /$regex/ in ${*}" "$hits" ;;
	esac
}

require_impl() { # <grep flag> <file> <pattern> <message>
	local flag=$1 file=$2 pattern=$3 message=$4 status
	if is_conflicted "$file"; then return 0; fi
	if [ ! -f "$file" ]; then
		local moved=""
		if [ -n "${upstream_status:-}" ]; then moved=$(upstream_rename_target "$file"); fi
		if [ -n "$moved" ] && [ -f "$moved" ]; then
			fail "$message" "file is missing: $file. Upstream renamed it to $moved; check foulplay's logic is there and update the path in rules()."
		else
			fail "$message" "file is missing: $file"
		fi
		return 0
	fi
	if grep -q "$flag" -- "$pattern" "$file"; then status=0; else status=$?; fi
	case $status in
	0) ;;
	1) fail "$message" "$file no longer contains: $pattern" ;;
	*) fail "a require rule could not run (grep exit $status); fix its pattern in rules()." "rule: $file: $pattern" ;;
	esac
}
require() { require_impl -F "$@"; }
require_re() { require_impl -E "$@"; }

gofmt_clean() { # <message>
	local message=$1 f unformatted lines l files=()
	if ! command -v gofmt >/dev/null 2>&1; then
		fail "$message" "gofmt is not installed, so formatting could not be checked."
		return 0
	fi
	while IFS= read -r f; do
		if [ -f "$f" ] && ! is_conflicted "$f"; then files+=("$f"); fi
	done < <(git ls-files -- '*.go')
	[ ${#files[@]} -eq 0 ] && return 0
	# gofmt also exits non-zero on syntax errors; those are listed too.
	unformatted=$(gofmt -l -- "${files[@]}" 2>&1) || true
	if [ -n "$unformatted" ]; then
		lines=()
		while IFS= read -r l; do lines+=("$l"); done <<<"$unformatted"
		fail "$message" "rule: gofmt -l must print nothing" "${lines[@]}"
	fi
}

check_drop_patterns() {
	local tracked f found=()
	git_capture tracked "list tracked files" ls-files
	while IFS= read -r f; do
		if [ -n "$f" ] && matches_drop_pattern "$f"; then found+=("$f"); fi
	done <<<"$tracked"
	if [ ${#found[@]} -gt 0 ]; then
		fail "files of removed features are tracked again (they match DROP_PATTERNS). Delete them with 'git rm', or narrow the pattern if a file was matched by mistake." \
			"${found[@]}"
	fi
}

run_rules() {
	section "foulplay rules"
	load_conflicted
	if [ ${#conflicted[@]} -gt 0 ]; then
		printf '  not checked until resolved: %s\n' "${conflicted[*]}"
	fi
	local before=$failures
	check_drop_patterns
	rules
	if [ "$failures" = "$before" ]; then echo "  ok"; fi
}

# --- merge analysis -------------------------------------------------------------
# Set by setup_merge_context: base, merge_ref, foulplay_deleted, upstream_status.

setup_merge_context() {
	merge_ref=$1
	base=$(git merge-base HEAD "$merge_ref") ||
		die 5 "cannot compute the merge base of HEAD and $merge_ref."
	base_short=$(git rev-parse --short "$base")
	# Paths foulplay removed: present at the merge base, gone in HEAD.
	git_capture foulplay_deleted "list files foulplay deleted" diff --no-renames --name-only --diff-filter=D "$base" HEAD
	# What upstream did to each path since the merge base, with renames:
	#   M<TAB>path  A<TAB>path  D<TAB>path  R<score><TAB>old<TAB>new
	git_capture upstream_status "list upstream changes" diff -M --name-status "$base" "$merge_ref"
}

upstream_status_of() { # <path>: M, A, D, R or empty (unchanged)
	printf '%s\n' "$upstream_status" | awk -F'\t' -v p="$1" '
		$1 ~ /^R/ && $2 == p { s = "R" }
		$1 !~ /^R/ && $2 == p { s = substr($1, 1, 1) }
		END { print s }'
}

upstream_rename_target() { # <old path>
	printf '%s\n' "$upstream_status" | awk -F'\t' -v p="$1" '$1 ~ /^R/ && $2 == p { print $3 }'
}

present_in_merge() { # tracked at any stage (including unmerged) or on disk
	git ls-files --error-unmatch -- "$1" >/dev/null 2>&1 || [ -e "$1" ]
}

drop_from_merge() { # also resolves a modify/delete conflict on the path
	local out
	if ! out=$(git rm -q -f --ignore-unmatch -- "$1" 2>&1); then
		die 5 "could not remove '$1' from the merge:" "$out"
	fi
	rm -f -- "$1" # left on disk if it was untracked
}

# Runs right after `git merge`: delete what foulplay removed, report new files.
drop_removed_paths() {
	local p target dropped_old=() dropped_renamed=() dropped_new=() review=()
	local added
	git_capture added "list files upstream added" diff --no-renames --name-only --diff-filter=A "$base" "$merge_ref"

	while IFS= read -r p; do
		if [ -z "$p" ]; then continue; fi
		if present_in_merge "$p"; then
			drop_from_merge "$p"
			dropped_old+=("$p")
		fi
		target=$(upstream_rename_target "$p")
		if [ -n "$target" ] && present_in_merge "$target"; then
			drop_from_merge "$target"
			dropped_renamed+=("$p -> $target")
		fi
	done <<<"$foulplay_deleted"

	while IFS= read -r p; do
		if [ -z "$p" ] || ! present_in_merge "$p"; then continue; fi
		if matches_drop_pattern "$p"; then
			drop_from_merge "$p"
			dropped_new+=("$p")
		else
			review+=("$p")
		fi
	done <<<"$added"

	section "removed features"
	if [ ${#dropped_old[@]} -gt 0 ]; then
		echo "  kept deleted (upstream changed files foulplay removed):"
		printf '    %s\n' "${dropped_old[@]}"
	fi
	if [ ${#dropped_renamed[@]} -gt 0 ]; then
		echo "  kept deleted (upstream renamed files foulplay removed):"
		printf '    %s\n' "${dropped_renamed[@]}"
	fi
	if [ ${#dropped_new[@]} -gt 0 ]; then
		echo "  NEW upstream files deleted by DROP_PATTERNS. Confirm each belongs to a removed feature;"
		echo "  if one does not, restore it with 'git checkout MERGE_HEAD -- <file>' and narrow the pattern:"
		printf '    %s\n' "${dropped_new[@]}"
	fi
	if [ ${#dropped_old[@]} -eq 0 ] && [ ${#dropped_renamed[@]} -eq 0 ] && [ ${#dropped_new[@]} -eq 0 ]; then
		echo "  upstream did not touch any removed feature"
	fi
	if [ ${#review[@]} -gt 0 ]; then
		echo
		echo "  new upstream files kept; check none of them belongs to a removed feature"
		echo "  (if one does: 'git rm' it and add a DROP_PATTERNS entry):"
		printf '    %s\n' "${review[@]}"
	fi
}

# During a merge: no file foulplay removed may be back (e.g. a modify/delete
# conflict resolved by keeping the file).
check_removed_stay_removed() {
	local p target back=()
	while IFS= read -r p; do
		if [ -z "$p" ]; then continue; fi
		if present_in_merge "$p" && ! is_conflicted "$p"; then back+=("$p"); fi
		target=$(upstream_rename_target "$p")
		if [ -n "$target" ] && present_in_merge "$target" && ! is_conflicted "$target"; then
			back+=("$target (upstream's new name for $p)")
		fi
	done <<<"$foulplay_deleted"
	if [ ${#back[@]} -gt 0 ]; then
		fail "files foulplay removed are back in the merge. Remove them with 'git rm <file>'; if upstream moved code foulplay needs into one, port that code instead." \
			"${back[@]}"
	fi
}

# A line worth tracking: more than brackets and short keywords.
significant() {
	local t
	t=$(printf '%s' "$1" | tr -d '[:space:]')
	[ ${#t} -ge 8 ] && [[ ! $t =~ ^[][(){},\;]*$ ]]
}

count_line() { # <line> <text>
	printf '%s\n' "$2" | grep -cxF -- "$1" || true
}

check_lines_preserved() { # <path in HEAD> <path in the merge result>
	local ours=$1 merged=$2 ours_diff head_text merged_text line text h m
	local lost=() revived=()
	git_capture ours_diff "diff foulplay's change to $ours" diff --no-renames -U0 --no-color "$base" HEAD -- "$ours"
	head_text=$(git show "HEAD:$ours" 2>/dev/null || true)
	merged_text=$(cat -- "$merged")
	while IFS= read -r line; do
		case $line in
		'+++'* | '---'*) continue ;;
		+*)
			text=${line#+}
			if ! significant "$text"; then continue; fi
			h=$(count_line "$text" "$head_text")
			m=$(count_line "$text" "$merged_text")
			if [ "$m" -lt "$h" ]; then lost+=("lost:    $text"); fi
			;;
		-*)
			text=${line#-}
			if ! significant "$text"; then continue; fi
			h=$(count_line "$text" "$head_text")
			m=$(count_line "$text" "$merged_text")
			if [ "$m" -gt "$h" ]; then revived+=("revived: $text"); fi
			;;
		esac
	done <<<"$ours_diff"
	if [ ${#lost[@]} -gt 0 ] || [ ${#revived[@]} -gt 0 ]; then
		local where=$merged
		if [ "$ours" != "$merged" ]; then where="$merged (upstream renamed it from $ours)"; fi
		fail "$where: the merge changed lines foulplay added (lost) or removed (revived). Compare with 'git diff HEAD -- $merged' and restore foulplay's version. If upstream's version is right after review, re-run: tools/sync-upstream.sh --check --accept $merged" \
			${lost[@]+"${lost[@]}"} ${revived[@]+"${revived[@]}"}
	fi
}

# Every file foulplay added or changed that upstream also touched.
check_foulplay_changes() {
	section "foulplay's changes in files upstream also changed"
	local ours_changed f st target checked=() a
	git_capture ours_changed "list files foulplay changed" diff --no-renames --name-only --diff-filter=AM "$base" HEAD
	while IFS= read -r f; do
		if [ -z "$f" ]; then continue; fi
		st=$(upstream_status_of "$f")
		case $st in
		'') continue ;;
		R) target=$(upstream_rename_target "$f") ;;
		*) target=$f ;;
		esac
		checked+=("$target")
		if is_conflicted "$target" || is_conflicted "$f"; then
			echo "  still conflicted, checked after resolving: $target"
		elif [ ! -f "$target" ] && in_array "$target" ${accepted[@]+"${accepted[@]}"}; then
			echo "  accepted after review (foulplay's change was ported elsewhere): $target"
		elif [ ! -f "$target" ]; then
			if [ "$st" = D ]; then
				fail "upstream deleted $f, which foulplay changed, so foulplay's change is gone too. Find where upstream moved that code and port foulplay's change there (or restore the file if foulplay still needs it). Once ported, re-run: tools/sync-upstream.sh --check --accept $f" \
					"foulplay's change: git diff $base_short HEAD -- $f"
			else
				fail "$target is gone after the merge, but foulplay changed it. Restore it or port foulplay's change, then re-run: tools/sync-upstream.sh --check --accept $target" \
					"foulplay's change: git diff $base_short HEAD -- $f"
			fi
		elif in_array "$target" ${accepted[@]+"${accepted[@]}"}; then
			echo "  accepted after review (line check skipped, rules and Go checks still apply): $target"
		else
			echo "  checking $target"
			check_lines_preserved "$f" "$target"
		fi
	done <<<"$ours_changed"
	if [ ${#checked[@]} -eq 0 ]; then echo "  none"; fi
	for a in ${accepted[@]+"${accepted[@]}"}; do
		if ! in_array "$a" ${checked[@]+"${checked[@]}"}; then
			fail "--accept $a: not a file both foulplay and upstream changed in this merge, so there is nothing to accept (typo?)." \
				"files that can be accepted: ${checked[*]+${checked[*]}}"
		fi
	done
}

# --- Go checks ------------------------------------------------------------------

go_log_dir=""

run_go_step() { # <name> <hint> <command>...
	local name=$1 hint=$2 log status tail_lines=() l
	shift 2
	log="$go_log_dir/$(printf '%s' "$name" | tr ' /' '--').log"
	printf '  %-20s' "$name"
	if "$@" >"$log" 2>&1; then
		echo "ok"
		return 0
	else
		status=$?
	fi
	echo "FAILED (exit $status)"
	while IFS= read -r l; do tail_lines+=("| $l"); done < <(tail -n 40 "$log")
	fail "'$*' failed. $hint" "full log: $log" ${tail_lines[@]+"${tail_lines[@]}"}
	go_failed=1
	return 1
}

run_go_checks() {
	section "Go checks"
	go_log_dir=$(git rev-parse --git-path foulplay-sync)
	mkdir -p "$go_log_dir" || die 5 "cannot create the log directory $go_log_dir"
	run_go_step "go mod tidy -diff" \
		"go.mod/go.sum are not tidy (or a new dependency could not be downloaded). Run 'go mod tidy', check it only drops dependencies of removed features, then 'git add go.mod go.sum'." \
		go mod tidy -diff &&
		run_go_step "go generate" \
			"Mock generation failed; usually an interface upstream changed no longer matches its //go:generate line." \
			go generate ./... &&
		run_go_step "go build" \
			"If it reports 'undefined' for something foulplay removed (OwnedApps, GetVersionMetadata, mcp...), upstream code now depends on a removed feature: delete or rewrite that upstream code, do not restore the feature." \
			go build ./... &&
		run_go_step "go vet" "Fix the reported problems." \
			go vet ./... &&
		run_go_step "go test" \
			"foulplay's tests (cmd/download_test.go relogin, cmd/state_directory_test.go, pkg/appstore/appstore_login_test.go, ...) guard its logic: a failure there means a foulplay change was lost in the merge. Upstream tests that use removed features must be deleted, not the feature restored." \
			go test ./... ||
		true
}

# --- result ---------------------------------------------------------------------

explain_conflicts() {
	local status code path
	git_capture status "read merge status" status --porcelain --untracked-files=no
	while IFS= read -r line; do
		code=${line:0:2}
		path=${line:3}
		case $code in
		UU) printf '    %s\n        both changed it: keep foulplay'"'"'s lines (see the rules) and take upstream'"'"'s other changes.\n' "$path" ;;
		AA) printf '    %s\n        both added it: merge the two versions.\n' "$path" ;;
		UD) printf '    %s\n        upstream deleted it, foulplay changed it: keep it (git add) only if foulplay still needs it,\n        otherwise git rm it and port foulplay'"'"'s change to where upstream moved the code.\n' "$path" ;;
		DU | AU | UA | DD) printf '    %s\n        %s conflict (rename/delete); see git status. Files foulplay removed must stay removed.\n' "$path" "$code" ;;
		esac
	done <<<"$status"
}

finish() { # <1 if a merge is in progress>
	local in_merge=$1 conflicts rerere_done=() f
	git_capture conflicts "list conflicted files" diff --name-only --diff-filter=U

	if [ "$in_merge" = 1 ] && [ -n "$conflicts" ]; then
		# Only content conflicts (both sides changed or added the file) get
		# markers; a modify/delete conflict never has them.
		local porcelain line
		git_capture porcelain "read merge status" status --porcelain --untracked-files=no
		while IFS= read -r line; do
			case ${line:0:2} in
			UU | AA)
				f=${line:3}
				if ! grep -qE '^(<<<<<<<|>>>>>>>)( |$)' "$f" 2>/dev/null; then rerere_done+=("$f"); fi
				;;
			esac
		done <<<"$porcelain"
		if [ ${#rerere_done[@]} -gt 0 ]; then
			echo
			echo "git rerere replayed an earlier resolution into these files; review them, then 'git add' them:"
			printf '  %s\n' "${rerere_done[@]}"
		fi
	fi

	echo
	if [ -n "$conflicts" ]; then
		echo "conflicts to resolve:"
		explain_conflicts
		echo "after resolving: git add <files> && tools/sync-upstream.sh --check"
		if [ "$failures" -gt 0 ]; then
			echo "Also fix the $failures failed check(s) above."
		fi
		echo "To give up on this merge: git merge --abort"
		exit 2
	fi
	if [ "$failures" -gt 0 ]; then
		echo "$failures check(s) failed. Fix them, then run: tools/sync-upstream.sh --check"
		if [ "$in_merge" = 1 ]; then echo "To give up on this merge: git merge --abort"; fi
		# The Go checks only run once everything else passed.
		if [ "$go_failed" = 1 ]; then exit 4; fi
		exit 3
	fi
	if [ "$in_merge" = 1 ]; then
		echo "all checks passed. Review with 'git diff --cached HEAD', then 'git commit'."
	else
		echo "all checks passed."
	fi
	exit 0
}

# Everything that runs after the merge has started (also by --check).
check_merge() {
	setup_merge_context "$(git rev-parse MERGE_HEAD)"
	load_conflicted
	check_foulplay_changes
	check_removed_stay_removed
	run_rules
	if [ ${#conflicted[@]} -gt 0 ] || [ "$failures" -gt 0 ]; then
		section "Go checks"
		echo "  skipped until the conflicts and failures above are fixed"
	else
		command -v go >/dev/null 2>&1 || die 1 "go is not installed or not on PATH; it is needed for the post-merge build and test checks."
		run_go_checks
	fi
	finish 1
}

# --- --check ----------------------------------------------------------------------

if [ "$mode" = check ]; then
	if [ -e "$merge_head_path" ]; then
		check_merge
	fi
	run_rules
	finish 0
fi

# --- shared preconditions (merge and setup) ---------------------------------------

git_dir=$(git rev-parse --git-dir)
if [ -e "$merge_head_path" ]; then
	die 1 "a merge is already in progress." \
		"Finish it (resolve, tools/sync-upstream.sh --check, git commit) or undo it with 'git merge --abort'."
fi
for state in rebase-merge rebase-apply CHERRY_PICK_HEAD REVERT_HEAD; do
	if [ -e "$git_dir/$state" ]; then
		die 1 "a rebase, cherry-pick or revert is in progress ($git_dir/$state exists)." \
			"Finish or abort it first (git status shows how)."
	fi
done
branch=$(git symbolic-ref --short -q HEAD) ||
	die 1 "HEAD is detached; check out the foulplay branch first (e.g. 'git switch main')."
if ! git diff --quiet || ! git diff --cached --quiet; then
	die 1 "the working tree has uncommitted changes; commit or stash them first ('git status' lists them)."
fi
untracked=$(git ls-files --others --exclude-standard)
if [ -n "$untracked" ]; then
	echo "warning: untracked files are present; Go checks will see any .go files among them:"
	printf '%s\n' "$untracked" | sed 's/^/  /'
fi

if [ $fetch = 1 ]; then
	if ! git remote get-url upstream >/dev/null 2>&1; then
		die 1 "there is no 'upstream' remote. Add it with:" \
			"  git remote add upstream https://github.com/majd/ipatool.git" \
			"or re-run with --no-fetch to merge a ref that is already fetched."
	fi
	echo "fetching upstream..."
	if ! fetch_output=$(git fetch --tags upstream 2>&1); then
		die 1 "'git fetch upstream' failed (network or remote problem):" "$fetch_output" \
			"Fix it, or re-run with --no-fetch to merge what is already fetched."
	fi
fi

git rev-parse --verify -q "$ref^{commit}" >/dev/null ||
	die 1 "'$ref' is not a commit. Use a fetched branch or tag such as upstream/main or v2.9.0 (see 'git branch -r' and 'git tag -l')."

upstream_commit=$(git rev-parse "$ref^{commit}")

# --- --setup ----------------------------------------------------------------------
# One-time initialisation: creates upstream-rewritten at the current upstream
# ref and records it as already merged into main with `git merge -s ours`.

if [ "$mode" = setup ]; then
	if git rev-parse --verify -q "$REWRITTEN_BRANCH" >/dev/null 2>&1; then
		die 1 "$REWRITTEN_BRANCH already exists." \
			"Delete it first if you want to redo setup: git branch -D $REWRITTEN_BRANCH"
	fi
	# Check that we share history with upstream (expected: fork point is 3b02b4c).
	git merge-base HEAD "$upstream_commit" >/dev/null 2>&1 ||
		die 1 "HEAD and '$ref' share no history; cannot set up rewritten branch." \
			"Make sure this checkout was forked from upstream (the fork point is 3b02b4c)."

	section "rewriting upstream (initial)"
	printf '  upstream commit: %s\n' "$(git rev-parse --short "$upstream_commit")"
	rewritten=$(rewrite_upstream "$upstream_commit")
	printf '  upstream-rewritten: %s\n' "$(git rev-parse --short "$rewritten")"

	section "recording upstream-rewritten as already merged (git merge -s ours)"
	git merge -s ours --no-edit "$REWRITTEN_BRANCH"
	echo "  done."

	echo
	echo "Setup complete."
	echo "  $REWRITTEN_BRANCH is at $(git rev-parse --short "$REWRITTEN_BRANCH")."
	echo "  Future syncs: tools/sync-upstream.sh"
	exit 0
fi

# --- merge: preconditions ---------------------------------------------------------

command -v go >/dev/null 2>&1 ||
	die 1 "go is not installed or not on PATH; it is needed for the post-merge build and test checks."

if ! git rev-parse --verify -q "$REWRITTEN_BRANCH" >/dev/null 2>&1; then
	die 1 "$REWRITTEN_BRANCH branch does not exist." \
		"Run the one-time setup first: tools/sync-upstream.sh --setup"
fi

if ! git merge-base HEAD "$upstream_commit" >/dev/null 2>&1; then
	die 1 "HEAD and '$ref' share no history, so git cannot merge them." \
		"foulplay was rebased onto upstream once (its first upstream commit is 3b02b4c). If the history" \
		"was re-imported from a snapshot, find the upstream commit with the same tree as the snapshot's" \
		"root commit and run: git rebase --onto <that-upstream-commit> <snapshot-root> $branch"
fi

# Already up to date if upstream-rewritten already incorporates upstream_commit
# AND that is already an ancestor of HEAD.
if git merge-base --is-ancestor "$upstream_commit" "$REWRITTEN_BRANCH" &&
	git merge-base --is-ancestor "$REWRITTEN_BRANCH" HEAD; then
	echo "already up to date with $ref ($(git rev-parse --short "$ref"))."
	run_rules
	finish 0
fi

# --- rewrite upstream → upstream-rewritten ----------------------------------------

section "rewriting upstream"
printf '  upstream commit: %s\n' "$(git rev-parse --short "$upstream_commit")"
rewritten=$(rewrite_upstream "$upstream_commit")
printf '  upstream-rewritten: %s → %s\n' \
	"$(git rev-parse --short "$REWRITTEN_BRANCH~1" 2>/dev/null || echo '(new)')" \
	"$(git rev-parse --short "$rewritten")"

# --- merge ------------------------------------------------------------------------

git config rerere.enabled true
git config rerere.autoupdate false

echo
echo "merging $REWRITTEN_BRANCH ($(git rev-parse --short "$REWRITTEN_BRANCH")) into $branch; merge base $(git rev-parse --short "$(git merge-base HEAD "$REWRITTEN_BRANCH")")"
# Non-zero is normal when there are conflicts; success is judged by MERGE_HEAD.
if merge_output=$(git merge --no-ff --no-commit "$REWRITTEN_BRANCH" 2>&1); then merge_status=0; else merge_status=$?; fi
printf '%s\n' "$merge_output" | sed 's/^/  /'
if [ ! -e "$merge_head_path" ]; then
	die 5 "git merge did not start (exit $merge_status); the repository is unchanged. See git's message above." \
		"Common cause: untracked files that upstream also adds. Move them away and run the script again."
fi

setup_merge_context "$(git rev-parse MERGE_HEAD)"
drop_removed_paths
if git diff --name-only "$base" "$merge_ref" -- go.mod | grep -q .; then
	echo
	echo "note: upstream changed go.mod; the Go checks verify it is tidy (dependencies of removed features stay out)."
fi
check_merge
