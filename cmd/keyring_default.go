package cmd

import (
	"github.com/byteness/keyring"
	"github.com/Tingruih/foulplay/pkg/keychain"
)

func openKeyring(config keyring.Config) (keychain.Keyring, error) {
	return keyring.Open(config) //nolint:wrapcheck
}
