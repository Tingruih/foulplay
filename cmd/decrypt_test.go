package cmd

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Tingruih/foulplay/pkg/appstore"
	"github.com/Tingruih/foulplay/pkg/log"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/cobra"
)

var _ = Describe("Decrypt flow shared by decrypt and get", func() {
	var output string

	BeforeEach(func() {
		previousDependencies := dependencies
		DeferCleanup(func() { dependencies = previousDependencies })
		dependencies.Logger = log.NewLogger(log.Args{})
		dependencies.Keychain = &fakeKeychain{items: map[string][]byte{credentialKeychainKey: make([]byte, 16)}}
		output = filepath.Join(GinkgoT().TempDir(), "out.ipa")
	})

	execute := func(cmd *cobra.Command, args ...string) error {
		cmd.SetArgs(args)
		cmd.SetContext(context.WithValue(context.Background(), interactiveKey, false))

		return cmd.Execute()
	}

	expectNoOutput := func() {
		_, err := os.Stat(output)
		Expect(err).To(MatchError(fs.ErrNotExist))
	}

	It("decrypt names the input in its error and writes nothing", func() {
		err := execute(decryptCmd(), "missing.ipa", "-o", output)
		Expect(err).To(MatchError(ContainSubstring("decrypt missing.ipa: input IPA:")))
		Expect(err).To(MatchError(fs.ErrNotExist))
		expectNoOutput()
	})

	It("get reports a failed decryption the same way and writes nothing", func() {
		// The fake download reports "app.pkg" but creates no file.
		store := &fakeDownloadAppStore{}
		err := execute(getCmdWithAppStore(func() appstore.AppStore { return store }), "-i", "42", "-o", output)
		Expect(err).To(MatchError(ContainSubstring("decrypt app.pkg: input IPA:")))
		Expect(err).To(MatchError(fs.ErrNotExist))
		expectNoOutput()
	})
})
