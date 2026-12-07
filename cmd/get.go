package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Tingruih/foulplay/internal/fairplay/decrypt"
	"github.com/Tingruih/foulplay/pkg/appstore"
	"github.com/avast/retry-go"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

// nolint:wrapcheck
func getCmd() *cobra.Command {
	return getCmdWithAppStore(func() appstore.AppStore { return dependencies.AppStore })
}

// getCmdWithAppStore is "download" immediately followed by "decrypt": it
// fetches the app into a temporary file, decrypts it with the stored
// credential, writes the finished IPA, and removes the encrypted download. The
// download half mirrors downloadCmd (same flags, purchase and relogin retry);
// the only output is the decrypted IPA.
//
//nolint:wrapcheck
func getCmdWithAppStore(appStore func() appstore.AppStore) *cobra.Command {
	var (
		acquireLicense    bool
		outputPath        string
		appID             int64
		bundleID          string
		externalVersionID string
		platformValue     string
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
			if appID == 0 && bundleID == "" {
				return errors.New("either the app ID or the bundle identifier must be specified")
			}

			// Load the credential before the download so a missing one fails
			// fast instead of after a long transfer.
			credential, err := loadCredential()
			if err != nil {
				return err
			}

			platform, err := appstore.ParsePlatform(platformValue)
			if err != nil {
				return err
			}

			tempDir, err := os.MkdirTemp("", "foulplay-get-")
			if err != nil {
				return fmt.Errorf("create temporary directory: %w", err)
			}
			defer os.RemoveAll(tempDir) //nolint:errcheck

			store := appStore()
			infoResult, err := store.AccountInfo()
			if err != nil {
				return err
			}

			acc := infoResult.Account
			var (
				lastErr          error
				purchaseRequired bool
				out              appstore.DownloadOutput
			)

			err = retry.Do(func() error {
				if errors.Is(lastErr, appstore.ErrPasswordTokenExpired) {
					refreshed, err := relogin(store, acc)
					if err != nil {
						return err
					}

					acc = refreshed
				}

				app := appstore.App{ID: appID, BundleID: bundleID}

				if bundleID != "" {
					lookupResult, err := store.Lookup(appstore.LookupInput{
						Account:  acc,
						BundleID: bundleID,
						Platform: platform,
					})
					if err != nil && (appID == 0 || !errors.Is(err, appstore.ErrAppNotFound)) {
						return err
					}

					if err == nil {
						app = lookupResult.App
					}
				}

				if errors.Is(lastErr, appstore.ErrLicenseRequired) {
					purchaseRequired = true
				}

				if purchaseRequired {
					err := store.Purchase(appstore.PurchaseInput{
						Account:  acc,
						App:      app,
						Platform: platform,
					})
					if err != nil && !errors.Is(err, appstore.ErrLicenseAlreadyExists) {
						return err
					}

					info, err := store.AccountInfo()
					if err != nil {
						return err
					}

					acc = info.Account
					purchaseRequired = false
				}

				interactive, _ := cmd.Context().Value(interactiveKey).(bool)
				var progress *progressbar.ProgressBar
				if interactive {
					progress = progressbar.NewOptions64(1,
						progressbar.OptionSetDescription("downloading"),
						progressbar.OptionSetWriter(os.Stdout),
						progressbar.OptionShowBytes(true),
						progressbar.OptionSetWidth(20),
						progressbar.OptionFullWidth(),
						progressbar.OptionThrottle(65*time.Millisecond),
						progressbar.OptionShowCount(),
						progressbar.OptionClearOnFinish(),
						progressbar.OptionSpinnerType(14),
						progressbar.OptionSetRenderBlankState(true),
						progressbar.OptionSetElapsedTime(false),
						progressbar.OptionSetPredictTime(false),
					)
				}

				downloaded, err := store.Download(appstore.DownloadInput{
					Context:           cmd.Context(),
					Account:           acc,
					App:               app,
					OutputPath:        tempDir,
					Progress:          progress,
					ExternalVersionID: externalVersionID,
					Platform:          platform,
				})
				if err != nil {
					return err
				}

				if err := replicateDownloadSinf(store, platform, downloaded); err != nil {
					return err
				}

				out = downloaded

				return nil
			},
				retry.LastErrorOnly(true),
				retry.DelayType(retry.FixedDelay),
				retry.Delay(time.Millisecond),
				retry.Attempts(3),
				retry.RetryIf(func(err error) bool {
					lastErr = err

					if errors.Is(err, appstore.ErrPasswordTokenExpired) {
						return true
					}

					if errors.Is(err, appstore.ErrLicenseRequired) && acquireLicense {
						return true
					}

					return false
				}),
			)
			if err != nil {
				return err
			}

			// Default the decrypted IPA to the download's natural name in the
			// current directory (not the temporary one).
			if outputPath == "" {
				outputPath = filepath.Base(out.DestinationPath)
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			result, err := decrypt.IPA(out.DestinationPath, outputPath, decrypt.IPAOptions{
				Context:    ctx,
				Credential: decrypt.StaticCredential(credential),
				Progress: func(p decrypt.Progress) {
					dependencies.Logger.Log().
						Str("binary", p.Binary).
						Int("pages", p.Pages).
						Bool("verified", p.Verified).
						Msgf("decrypted %d/%d", p.Index, p.Total)
				},
			})
			if err != nil {
				return fmt.Errorf("decrypt %s: %w", out.DestinationPath, err)
			}

			for _, binary := range result.Unverified {
				dependencies.Logger.Log().
					Str("binary", binary).
					Msg("code signature has no pre-encryption hashes; plaintext not verified")
			}

			dependencies.Logger.Log().
				Str("output", outputPath).
				Int("binaries", len(result.Targets)).
				Int("pages", result.Pages).
				Int("unverified", len(result.Unverified)).
				Bool("success", true).
				Send()

			return nil
		},
	}

	cmd.Flags().Int64VarP(&appID, "app-id", "i", 0, "ID of the target app (required)")
	cmd.Flags().StringVarP(&bundleID, "bundle-identifier", "b", "", "The bundle identifier of the target app (overrides the app ID when found)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "The destination path of the decrypted IPA (default: <app>_<version>.ipa in the current directory); never overwritten")
	cmd.Flags().StringVar(&externalVersionID, "external-version-id", "", "External version identifier of the target app (defaults to latest version when not specified)")
	cmd.Flags().StringVar(&platformValue, "platform", "", "Platform to download for: iphone (iOS), ipad (iPadOS), appletv (tvOS), watchos, visionos, or macos")
	cmd.Flags().BoolVar(&acquireLicense, "purchase", false, "Obtain a license for the app if needed")

	return cmd
}
