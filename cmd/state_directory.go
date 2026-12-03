package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/Tingruih/foulplay/internal/fphome"
	"github.com/Tingruih/foulplay/pkg/util/operatingsystem"
)

// StateDirectoryName is the session-state subdirectory of ~/.foulplay.
const StateDirectoryName = "state"

// prepareStateDirectory returns ~/.foulplay/state, creating it with 0700.
// Unlike upstream ipatool there is no XDG override or legacy migration:
// all persisted data stays under ~/.foulplay.
func prepareStateDirectory(os operatingsystem.OperatingSystem, homeDirectory string) (string, error) {
	stateDirectory := filepath.Join(homeDirectory, fphome.DirectoryName, StateDirectoryName)

	if err := os.MkdirAll(stateDirectory, 0700); err != nil {
		return "", fmt.Errorf("failed to create state directory: %w", err)
	}

	return stateDirectory, nil
}
