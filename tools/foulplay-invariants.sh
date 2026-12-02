# foulplay invariants, sourced by tools/sync-upstream.sh (not run directly).
#
# Two kinds of rule; each message says why the rule exists and how to fix it.
#
#   forbid  <pathspec...> -- <ERE> -- <message>
#       Fails if <ERE> matches any tracked file selected by the pathspecs
#       (git pathspec syntax, e.g. '*.go' or ':(exclude)*_test.go').
#       Use it for removed features that must not come back inside files we
#       keep, where tools/upstream-dropped.txt (whole files) cannot help.
#
#   require <file> -- <fixed string> -- <message>
#       Fails if <file> is missing or does not contain <fixed string>.
#       Use it for foulplay-specific logic an upstream merge must not
#       overwrite.
#
#   require_match <file> -- <ERE> -- <message>
#       Like require, but with an extended regular expression, for logic that
#       may legitimately be reworded (e.g. Marshal vs MarshalIndent).
#
# Add a rule whenever foulplay removes a feature or adds logic to an upstream
# file.

# --- removed commands and APIs -------------------------------------------------

forbid '*.go' -- 'mcpCmd\(|listPurchasesCmd\(|getVersionMetadataCmd\(' -- \
	"removed command registered again (mcp / list-purchases / get-version-metadata). foulplay dropped these; delete the AddCommand/usage that upstream re-added."

forbid '*.go' -- 'OwnedApps|GetVersionMetadata' -- \
	"removed App Store API used again (OwnedApps / GetVersionMetadata). Upstream code now depends on a feature foulplay deleted; drop or rewrite that code instead of restoring the feature."

forbid '*.go' 'go.mod' -- 'modelcontextprotocol/go-sdk|bodgit/sevenzip' -- \
	"dependency of a removed feature is back (MCP SDK / 7z for Windows). Remove the importing code, then run 'go mod tidy'."

# --- Windows and iOS CLI -------------------------------------------------------

forbid 'internal/sap/unicorn/*.go' ':(exclude)*_test.go' -- '"windows/|archiveSevenZip|archiveTarZstd' -- \
	"Windows unicorn runtime is back in internal/sap/unicorn. foulplay targets macOS and Linux only; remove the Windows artifact/archive code."

forbid '*.go' -- '^//go:build .*windows' -- \
	"a build constraint mentions windows. foulplay does not build for Windows; drop the windows branch of the constraint (or the file, and list it in tools/upstream-dropped.txt)."

forbid 'pkg/util/machine/*.go' ':(exclude)*_test.go' -- 'HOMEDRIVE|HOMEPATH' -- \
	"Windows home-directory handling is back in pkg/util/machine. foulplay uses \$HOME only."

forbid '.github/workflows/*' -- '[Ww]indows|build-ios|ios-arm64' -- \
	"CI builds Windows or the iOS CLI again. Remove those jobs/steps; foulplay ships macOS and Linux binaries only."

# --- everything persisted lives in ~/.foulplay ---------------------------------

forbid '*.go' ':(exclude)*_test.go' -- 'XDG_STATE_HOME|XDG_DATA_HOME|"\.ipatool"' -- \
	"upstream state-directory logic is back (XDG override or ~/.ipatool). foulplay keeps all state in ~/.foulplay/state; keep cmd/state_directory.go on fphome."

forbid '*.go' ':(exclude)*_test.go' -- 'os\.UserCacheDir\(|os\.UserConfigDir\(' -- \
	"code writes to the OS cache/config directory. foulplay keeps caches in ~/.foulplay/cache; use fphome.Cache(...) instead."

forbid '*.go' ':(exclude)*_test.go' -- 'ipatool-auth\.service' -- \
	"keyring service name is ipatool's again. foulplay uses foulplay-auth.service so it never shares ipatool's credentials."

require internal/fphome/fphome.go -- 'DirectoryName = ".foulplay"' -- \
	"fphome no longer pins the root to ~/.foulplay."

require cmd/state_directory.go -- 'filepath.Join(homeDirectory, fphome.DirectoryName, StateDirectoryName)' -- \
	"session state no longer goes to ~/.foulplay/state (cmd/state_directory.go was overwritten)."

require internal/sap/assets/assets.go -- 'fphome.Cache("sap", assetCacheDirectory)' -- \
	"Apple framework cache no longer goes to ~/.foulplay/cache/sap (assets.go cacheDirectory was overwritten)."

require internal/sap/unicorn/cache_runtime.go -- 'fphome.Cache("unicorn", unicornVersion)' -- \
	"unicorn cache no longer goes to ~/.foulplay/cache/unicorn (cache_runtime.go was overwritten)."

require cmd/constants.go -- 'KeychainServiceName = "foulplay-auth.service"' -- \
	"keyring service name is no longer foulplay-auth.service."

# --- the Apple ID password is never persisted -----------------------------------

require pkg/appstore/appstore_login.go -- 'stored.Password = ""' -- \
	"login persists the account without clearing the password. foulplay must never store the Apple ID password; restore the 'stored := acc; stored.Password = \"\"' block before json.Marshal."

require_match pkg/appstore/appstore_login.go -- 'json\.Marshal[A-Za-z]*\(stored[,)]' -- \
	"login marshals the account directly instead of the password-free copy (stored)."

forbid 'pkg/appstore/appstore_login.go' -- 'json\.Marshal[A-Za-z]*\(acc[,)]' -- \
	"login marshals 'acc' (which still holds the password) instead of the password-free copy 'stored'."

forbid 'cmd/*.go' ':(exclude)*_test.go' ':(exclude)cmd/relogin.go' -- 'Password: +acc\.Password' -- \
	"a command re-authenticates with acc.Password directly. Use relogin() from cmd/relogin.go so an expired session asks for 'auth login' instead of retrying with an empty password."

require cmd/relogin.go -- 'return appstore.Account{}, errSessionExpired' -- \
	"relogin() no longer refuses to sign in without an in-memory password."

require cmd/download.go -- 'relogin(store, acc)' -- \
	"download no longer refreshes the session through relogin()."

require cmd/purchase.go -- 'relogin(store, acc)' -- \
	"purchase no longer refreshes the session through relogin()."

require cmd/list_versions.go -- 'relogin(dependencies.AppStore, acc)' -- \
	"list-versions no longer refreshes the session through relogin()."
