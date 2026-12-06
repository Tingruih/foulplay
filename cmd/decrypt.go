package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Tingruih/foulplay/pkg/fairplay/decrypt"
	"github.com/spf13/cobra"
)

func decryptCmd() *cobra.Command {
	var credentialPath, outputPath string

	cmd := &cobra.Command{
		Use:   "decrypt <ipa>",
		Short: "Decrypt the FairPlay-encrypted binaries of an IPA offline",
		Long: `Decrypt every FairPlay-encrypted binary (arm64, arm64_32, arm) of an IPA
with the account's 16-byte credential, verify the plaintext against the code
signature, and write a new IPA. The input is never modified and an existing
output is never overwritten.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			input := args[0]

			if credentialPath == "" {
				return errors.New("a credential is required; use the \"--credential\" flag")
			}

			raw, err := os.ReadFile(credentialPath)
			if err != nil {
				return fmt.Errorf("read credential: %w", err)
			}

			credential, err := decrypt.ParseCredential(raw)
			if err != nil {
				return fmt.Errorf("credential %s: %w", credentialPath, err)
			}

			if outputPath == "" {
				outputPath = decryptedPath(input)
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			result, err := decrypt.IPA(input, outputPath, decrypt.IPAOptions{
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
				return fmt.Errorf("decrypt %s: %w", input, err)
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

	cmd.Flags().StringVarP(&credentialPath, "credential", "c", "", "16-byte FairPlay credential file of the account that owns the app (required)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "destination of the decrypted IPA (default: <input>.decrypted.ipa); never overwritten")

	return cmd
}

// decryptedPath turns "App_1.0.ipa" into "App_1.0.decrypted.ipa" next to it.
func decryptedPath(input string) string {
	return strings.TrimSuffix(input, filepath.Ext(input)) + ".decrypted.ipa"
}
