// Package fphome locates foulplay's single on-disk root. Everything the binary
// persists (session state, keyring files, downloaded runtime caches) lives
// under $HOME/.foulplay so that removing that one directory removes it all.
package fphome

import (
	"fmt"
	"os"
	"path/filepath"
)

// DirectoryName is the root directory created inside the user's home.
const DirectoryName = ".foulplay"

// Root returns $HOME/.foulplay without creating it.
func Root() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}

	return filepath.Join(home, DirectoryName), nil
}

// Cache returns $HOME/.foulplay/cache joined with parts, without creating it.
func Cache(parts ...string) (string, error) {
	root, err := Root()
	if err != nil {
		return "", err
	}

	return filepath.Join(append([]string{root, "cache"}, parts...)...), nil
}
