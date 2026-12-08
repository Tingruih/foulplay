package cmd

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/Tingruih/foulplay/pkg/appstore"
	"github.com/avast/retry-go"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

// nolint:wrapcheck
func downloadCmd() *cobra.Command {
	return downloadCmdWithAppStore(func() appstore.AppStore { return dependencies.AppStore })
}

//nolint:wrapcheck
func downloadCmdWithAppStore(appStore func() appstore.AppStore) *cobra.Command {
	var (
		app        appFlags
		outputPath string
	)

	cmd := &cobra.Command{
		Use:   "download",
		Short: "Download iOS, iPadOS, tvOS, watchOS, visionOS, and macOS app packages from the App Store",
		RunE: func(cmd *cobra.Command, args []string) error {
			request, err := app.request(cmd, outputPath)
			if err != nil {
				return err
			}

			result, err := downloadApp(cmd.Context(), appStore(), request)
			if err != nil {
				return err
			}

			dependencies.Logger.Log().
				Str("output", result.Output.DestinationPath).
				Bool("purchased", result.Purchased).
				Bool("success", true).
				Send()

			return nil
		},
	}

	app.register(cmd)
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "The destination path of the downloaded app package")

	return cmd
}

// appFlags are the app-selection flags shared by "download" and "get", so the
// two commands always accept the same app, version, platform and purchase
// options. Each command registers its own --output, whose meaning differs.
type appFlags struct {
	appID             int64
	bundleID          string
	externalVersionID string
	platform          string
	acquireLicense    bool
}

func (f *appFlags) register(cmd *cobra.Command) {
	cmd.Flags().Int64VarP(&f.appID, "app-id", "i", 0, "ID of the target app (required)")
	cmd.Flags().StringVarP(&f.bundleID, "bundle-identifier", "b", "", "The bundle identifier of the target app (overrides the app ID when found)")
	cmd.Flags().StringVar(&f.externalVersionID, "external-version-id", "", "External version identifier of the target app (defaults to latest version when not specified)")
	cmd.Flags().StringVar(&f.platform, "platform", "", "Platform to download for: iphone (iOS), ipad (iPadOS), appletv (tvOS), watchos, visionos, or macos")
	cmd.Flags().BoolVar(&f.acquireLicense, "purchase", false, "Obtain a license for the app if needed")
}

// request validates the flags and turns them into a downloadRequest that
// downloads into outputPath. It touches nothing (credential, account,
// network), so callers run it first and a usage mistake fails at once.
func (f *appFlags) request(cmd *cobra.Command, outputPath string) (downloadRequest, error) {
	if f.appID == 0 && f.bundleID == "" {
		return downloadRequest{}, errors.New("either the app ID or the bundle identifier must be specified")
	}

	platform, err := appstore.ParsePlatform(f.platform)
	if err != nil {
		return downloadRequest{}, err //nolint:wrapcheck
	}

	interactive, _ := cmd.Context().Value(interactiveKey).(bool)

	return downloadRequest{
		AppID:             f.appID,
		BundleID:          f.bundleID,
		ExternalVersionID: f.externalVersionID,
		Platform:          platform,
		OutputPath:        outputPath,
		AcquireLicense:    f.acquireLicense,
		Interactive:       interactive,
	}, nil
}

// downloadRequest is everything downloadApp needs to fetch one app package.
type downloadRequest struct {
	AppID             int64
	BundleID          string
	ExternalVersionID string
	Platform          appstore.Platform
	// OutputPath is a file or directory, as for appstore.DownloadInput.
	OutputPath string
	// AcquireLicense purchases the app when the download needs a license.
	AcquireLicense bool
	// Interactive shows a progress bar.
	Interactive bool
}

// downloadResult is a finished download.
type downloadResult struct {
	Output appstore.DownloadOutput
	// Purchased is true when a license was obtained during this download.
	Purchased bool
}

// downloadApp resolves the app, downloads its package and replicates its
// SINF. It retries an expired session (relogin) and, with AcquireLicense, a
// missing license (purchase), at most three attempts in total.
//
//nolint:wrapcheck
func downloadApp(ctx context.Context, store appstore.AppStore, req downloadRequest) (downloadResult, error) {
	infoResult, err := store.AccountInfo()
	if err != nil {
		return downloadResult{}, err
	}

	var (
		acc              = infoResult.Account
		lastErr          error
		purchaseRequired bool
		result           downloadResult
	)

	err = retry.Do(func() error {
		if errors.Is(lastErr, appstore.ErrPasswordTokenExpired) {
			refreshed, err := relogin(store, acc)
			if err != nil {
				return err
			}

			acc = refreshed
		}

		app := appstore.App{ID: req.AppID, BundleID: req.BundleID}

		if req.BundleID != "" {
			lookupResult, err := store.Lookup(appstore.LookupInput{
				Account:  acc,
				BundleID: req.BundleID,
				Platform: req.Platform,
			})
			if err != nil && (req.AppID == 0 || !errors.Is(err, appstore.ErrAppNotFound)) {
				return err
			}

			// Delisted apps may still be downloadable by their numeric ID.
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
				Platform: req.Platform,
			})
			if err != nil && !errors.Is(err, appstore.ErrLicenseAlreadyExists) {
				return err
			}

			// Purchasing may persist a server-corrected storefront.
			info, err := store.AccountInfo()
			if err != nil {
				return err
			}

			acc = info.Account
			purchaseRequired = false
			result.Purchased = true
			dependencies.Logger.Verbose().
				Bool("success", true).
				Msg("purchase")
		}

		var progress *progressbar.ProgressBar
		if req.Interactive {
			progress = newDownloadProgress()
		}

		out, err := store.Download(appstore.DownloadInput{
			Context:           ctx,
			Account:           acc,
			App:               app,
			OutputPath:        req.OutputPath,
			Progress:          progress,
			ExternalVersionID: req.ExternalVersionID,
			Platform:          req.Platform,
		})
		if err != nil {
			return err
		}

		if err := replicateDownloadSinf(store, req.Platform, out); err != nil {
			return err
		}

		result.Output = out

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

			if errors.Is(err, appstore.ErrLicenseRequired) && req.AcquireLicense {
				return true
			}

			return false
		}),
	)
	if err != nil {
		return downloadResult{}, err
	}

	return result, nil
}

// newDownloadProgress is the progress bar shown while a package downloads.
func newDownloadProgress() *progressbar.ProgressBar {
	return progressbar.NewOptions64(1,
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

type sinfReplicator interface {
	ReplicateSinf(input appstore.ReplicateSinfInput) error
}

//nolint:wrapcheck
func replicateDownloadSinf(store sinfReplicator, platform appstore.Platform, out appstore.DownloadOutput) error {
	if platform == appstore.PlatformMacOS && len(out.Sinfs) == 0 {
		return nil
	}

	return store.ReplicateSinf(appstore.ReplicateSinfInput{Sinfs: out.Sinfs, PackagePath: out.DestinationPath})
}
