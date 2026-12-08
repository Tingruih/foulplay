package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Tingruih/foulplay/internal/fairplay/decrypt"
	"github.com/spf13/cobra"
)

func decryptCmd() *cobra.Command {
	var outputPath string

	cmd := &cobra.Command{
		Use:   "decrypt <ipa>",
		Short: "Decrypt the FairPlay-encrypted binaries of an IPA offline",
		Long: `Decrypt every FairPlay-encrypted binary (arm64, arm64_32, arm) of an IPA
with the account's stored 16-byte credential, verify the plaintext against the
code signature, and write a new IPA. The credential comes from the keychain;
run "foulplay retrieve" once first. The input is never modified and an existing
output is never overwritten.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			input := args[0]

			credential, err := loadCredential()
			if err != nil {
				return err
			}

			if outputPath == "" {
				outputPath = decryptedPath(input)
			}

			return decryptIPA(cmd.Context(), input, outputPath, credential)
		},
	}

	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "destination of the decrypted IPA (default: <input>.decrypted.ipa); never overwritten")

	return cmd
}

// decryptIPA decrypts the IPA at input into output with credential, shared by
// "decrypt" and "get". Ctrl-C or SIGTERM cancels it between binaries. It logs
// one line per decrypted binary, a warning for each binary whose plaintext
// could not be verified, and the final result.
func decryptIPA(ctx context.Context, input, output string, credential decrypt.Credential) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	result, err := decrypt.IPA(input, output, decrypt.IPAOptions{
		Context:    ctx,
		Credential: credential,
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
		Str("output", output).
		Int("binaries", len(result.Targets)).
		Int("pages", result.Pages).
		Int("unverified", len(result.Unverified)).
		Bool("success", true).
		Send()

	return nil
}

// decryptedPath turns "App_1.0.ipa" into "App_1.0.decrypted.ipa" next to it.
func decryptedPath(input string) string {
	return strings.TrimSuffix(input, filepath.Ext(input)) + ".decrypted.ipa"
}
