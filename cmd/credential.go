package cmd

import (
	"errors"
	"fmt"

	"github.com/Tingruih/foulplay/internal/fairplay/decrypt"
	"github.com/byteness/keyring"
)

// credentialKeychainKey is the keyring item that holds the account's 16-byte
// FairPlay credential. It lives in the same keyring as the App Store session
// ("account", "anisette-v4", …) under the KeychainServiceName service, so one
// `auth revoke` or deleting ~/.foulplay removes it alongside everything else.
//
// The credential is account-scoped, not per-app: one value decrypts every app
// the signed-in account owns. `retrieve` writes it once; `decrypt` and `get`
// read it. Only one is kept, matching the single stored App Store account.
const credentialKeychainKey = "fairplay-credential"

// errNoCredential is returned when no credential has been stored yet. It does
// not wrap keyring.ErrKeyNotFound, so callers surface the hint instead of a
// raw backend error.
var errNoCredential = errors.New(`no FairPlay credential found; run "foulplay retrieve" first`)

// loadCredential reads the stored credential from the keyring. It returns
// errNoCredential when nothing has been stored yet.
func loadCredential() (decrypt.Credential, error) {
	raw, err := dependencies.Keychain.Get(credentialKeychainKey)
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) {
			return decrypt.Credential{}, errNoCredential
		}

		return decrypt.Credential{}, fmt.Errorf("read stored credential: %w", err)
	}

	credential, err := decrypt.ParseCredential(raw)
	if err != nil {
		return decrypt.Credential{}, fmt.Errorf("stored credential is invalid: %w", err)
	}

	return credential, nil
}

// storeCredential writes credential to the keyring, replacing any previous
// one. A later retrieve for a different account overwrites it.
func storeCredential(credential decrypt.Credential) error {
	if err := dependencies.Keychain.Set(credentialKeychainKey, credential[:]); err != nil {
		return fmt.Errorf("store credential: %w", err)
	}

	return nil
}
