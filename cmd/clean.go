package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Tingruih/foulplay/internal/fphome"
	"github.com/byteness/keyring"
	"github.com/spf13/cobra"
)

func cleanCmd() *cobra.Command {
	var yes bool

	cmd := &cobra.Command{
		Use:   "clean",
		Short: "Delete ~/.foulplay and every secret foulplay stored in the keyring",
		Long: `Remove everything foulplay keeps on this machine:

  - every keyring item under the "` + KeychainServiceName + `" service
    (App Store session, anisette state, kbsync cache, FairPlay credential)
  - the ~/.foulplay directory (config, session state, caches, and the
    encrypted keyring files used when no system keychain is available)

You will need to run "foulplay auth login" and "foulplay retrieve" again
afterwards. Nothing on the jailbroken device is touched.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			interactive, _ := cmd.Context().Value(interactiveKey).(bool)
			root := filepath.Join(dependencies.Machine.HomeDirectory(), fphome.DirectoryName)

			if !yes {
				if !interactive {
					return errors.New("refusing to delete without confirmation in non-interactive mode; use the \"--yes\" flag")
				}

				ok, err := promptYesNo(cmd.Context(), "Delete"+root+" and all foulplay secrets in the keyring?", false)
				if err != nil {
					return err
				}

				if !ok {
					dependencies.Logger.Log().Bool("success", false).Str("reason", "cancelled").Send()

					return nil
				}
			}

			removed, err := cleanAll(root, interactive)
			if err != nil {
				return err
			}

			dependencies.Logger.Log().
				Str("directory", root).
				Int("keyringItemsRemoved", removed).
				Bool("success", true).
				Send()

			return nil
		},
	}

	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "delete without asking for confirmation")

	return cmd
}

// cleanAll removes foulplay's keyring items and then the root directory. The
// keyring goes first: the file backend lives inside root, and listing it
// recreates its directory, so deleting root last leaves nothing behind.
func cleanAll(root string, interactive bool) (int, error) {
	removed, keyringErr := removeKeyringItems(filepath.Join(root, StateDirectoryName), interactive)

	var dirErr error
	if err := os.RemoveAll(root); err != nil {
		dirErr = fmt.Errorf("remove %s: %w", root, err)
	}

	return removed, errors.Join(keyringErr, dirErr)
}

// removeKeyringItems deletes every item under KeychainServiceName from the
// system keyring and returns how many it removed. Only the system backends
// are opened: the file backend's items are files under ~/.foulplay and are
// deleted with that directory. No system keyring at all is not an error.
func removeKeyringItems(stateDirectory string, interactive bool) (int, error) {
	config := keyringConfig(stateDirectory, interactive)
	config.AllowedBackends = []keyring.BackendType{
		keyring.KeychainBackend,
		keyring.SecretServiceBackend,
	}

	ring, err := keyring.Open(config)
	if errors.Is(err, keyring.ErrNoAvailImpl) {
		return 0, nil
	}

	if err != nil {
		return 0, fmt.Errorf("open keyring: %w", err)
	}

	keys, err := ring.Keys()
	if err != nil {
		return 0, fmt.Errorf("list keyring items: %w", err)
	}

	removed := 0

	var errs []error

	for _, key := range keys {
		err := ring.Remove(key)
		if errors.Is(err, keyring.ErrKeyNotFound) || errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			errs = append(errs, fmt.Errorf("remove keyring item %q: %w", key, err))

			continue
		}

		removed++
	}

	return removed, errors.Join(errs...)
}
