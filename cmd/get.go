package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Tingruih/foulplay/pkg/appstore"
	"github.com/spf13/cobra"
)

// nolint:wrapcheck
func getCmd() *cobra.Command {
	return getCmdWithAppStore(func() appstore.AppStore { return dependencies.AppStore })
}

// getCmdWithAppStore is "download" immediately followed by "decrypt": it
// fetches the app into a temporary file, decrypts it with the stored
// credential, writes the finished IPA, and removes the encrypted download. The
// download half is downloadApp, shared with downloadCmd (same flags, purchase
// and relogin retry); the only output is the decrypted IPA.
//
//nolint:wrapcheck
func getCmdWithAppStore(appStore func() appstore.AppStore) *cobra.Command {
	var (
		app        appFlags
		outputPath string
	)

	cmd := &cobra.Command{
		Use:   "get",
		Short: "Download an App Store app and decrypt it in one step",
		Long: `Download an app from the App Store and immediately decrypt its FairPlay
binaries with the account's stored credential, writing a ready-to-use IPA. The
encrypted download is kept in a temporary file and removed afterwards.

The credential comes from the keychain, so run "foulplay retrieve" once before
using this command.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The encrypted download goes to a temporary directory, set below.
			request, err := app.request(cmd, "")
			if err != nil {
				return err
			}

			// Load the credential before the download so a missing one fails
			// fast instead of after a long transfer.
			credential, err := loadCredential()
			if err != nil {
				return err
			}

			tempDir, err := os.MkdirTemp("", "foulplay-get-")
			if err != nil {
				return fmt.Errorf("create temporary directory: %w", err)
			}
			defer os.RemoveAll(tempDir) //nolint:errcheck

			request.OutputPath = tempDir

			downloaded, err := downloadApp(cmd.Context(), appStore(), request)
			if err != nil {
				return err
			}

			encrypted := downloaded.Output.DestinationPath

			// Default the decrypted IPA to the download's natural name in the
			// current directory (not the temporary one).
			if outputPath == "" {
				outputPath = filepath.Base(encrypted)
			}

			return decryptIPA(cmd.Context(), encrypted, outputPath, credential)
		},
	}

	app.register(cmd)
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "The destination path of the decrypted IPA (default: <app>_<version>.ipa in the current directory); overwritten if it exists")

	return cmd
}
