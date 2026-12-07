package appstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"

	"github.com/byteness/keyring"
)

// ErrNotSignedIn is returned by AccountInfo when no App Store account is
// stored in the keychain, i.e. "foulplay auth login" has not been run yet.
var ErrNotSignedIn = errors.New("not signed in")

type AccountInfoOutput struct {
	Account Account
}

// notSignedInError reports a missing stored account with an actionable hint
// instead of the raw backend error. It matches ErrNotSignedIn and still wraps
// the backend's not-found error, so errors.Is(err, keyring.ErrKeyNotFound)
// keeps working for callers that treat a missing account as a first login.
type notSignedInError struct {
	cause error
}

func (e *notSignedInError) Error() string {
	return `not signed in: no App Store account is stored in the keychain; run 'foulplay auth login' first`
}

func (e *notSignedInError) Is(target error) bool { return target == ErrNotSignedIn }

func (e *notSignedInError) Unwrap() error { return e.cause }

func (t *appstore) AccountInfo() (AccountInfoOutput, error) {
	data, err := t.keychain.Get("account")
	if err != nil {
		if errors.Is(err, keyring.ErrKeyNotFound) || errors.Is(err, fs.ErrNotExist) {
			return AccountInfoOutput{}, &notSignedInError{cause: err}
		}

		return AccountInfoOutput{}, fmt.Errorf("failed to get account: %w", err)
	}

	var acc Account

	err = json.Unmarshal(data, &acc)
	if err != nil {
		return AccountInfoOutput{}, fmt.Errorf("failed to unmarshal json: %w", err)
	}

	return AccountInfoOutput{
		Account: acc,
	}, nil
}
