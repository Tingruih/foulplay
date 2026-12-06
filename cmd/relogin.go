package cmd

import (
	"errors"

	"github.com/Tingruih/foulplay/pkg/appstore"
)

// errSessionExpired is returned when the saved App Store session expired.
// foulplay never stores the Apple ID password, so it cannot sign in again on
// its own; the user has to run `auth login`.
var errSessionExpired = errors.New("session expired; run `auth login` to sign in to the App Store again")

// relogin refreshes an expired session. It only succeeds when acc still holds
// a password in memory (from a login earlier in this process). The returned
// errSessionExpired deliberately does not wrap ErrPasswordTokenExpired, so the
// callers' retry loops stop instead of retrying a login that cannot succeed.
func relogin(store appstore.AppStore, acc appstore.Account) (appstore.Account, error) {
	if acc.Password == "" {
		return appstore.Account{}, errSessionExpired
	}

	res, err := store.Login(appstore.LoginInput{Email: acc.Email, Password: acc.Password})
	if err != nil {
		return appstore.Account{}, err //nolint:wrapcheck
	}

	return res.Account, nil
}
