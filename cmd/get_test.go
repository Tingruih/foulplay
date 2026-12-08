package cmd

import (
	"context"

	"github.com/Tingruih/foulplay/pkg/appstore"
	"github.com/Tingruih/foulplay/pkg/log"
	"github.com/byteness/keyring"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/pflag"
)

var _ = Describe("Get command", func() {
	var (
		store *fakeDownloadAppStore
		ring  *fakeKeychain
	)

	BeforeEach(func() {
		store = &fakeDownloadAppStore{}
		ring = &fakeKeychain{items: map[string][]byte{}}
		previousDependencies := dependencies
		DeferCleanup(func() { dependencies = previousDependencies })
		dependencies.Logger = log.NewLogger(log.Args{})
		dependencies.Keychain = ring
	})

	execute := func(args ...string) error {
		cmd := getCmdWithAppStore(func() appstore.AppStore { return store })
		cmd.SetArgs(args)
		cmd.SetContext(context.WithValue(context.Background(), interactiveKey, false))

		return cmd.Execute()
	}

	It("accepts the same flags as download, apart from --output", func() {
		flags := func(set *pflag.FlagSet) map[string]string {
			out := map[string]string{}
			set.VisitAll(func(flag *pflag.Flag) {
				if flag.Name != "output" {
					out[flag.Name] = flag.Shorthand + "|" + flag.Usage
				}
			})

			return out
		}

		Expect(flags(getCmd().Flags())).To(Equal(flags(downloadCmd().Flags())))
	})

	It("rejects a missing app before reading the credential or the account", func() {
		Expect(execute()).To(MatchError("either the app ID or the bundle identifier must be specified"))
		Expect(ring.gets).To(BeEmpty())
		Expect(store.accountInfoCalls).To(BeZero())
	})

	It("rejects an unknown platform before reading the credential", func() {
		Expect(execute("-i", "42", "--platform", "unknown")).To(MatchError(`invalid platform "unknown"`))
		Expect(ring.gets).To(BeEmpty())
	})

	It("fails on a missing credential before touching the App Store", func() {
		Expect(execute("-i", "42")).To(MatchError(errNoCredential))
		Expect(ring.gets).To(Equal([]string{credentialKeychainKey}))
		Expect(store.accountInfoCalls).To(BeZero())
		Expect(store.downloadInputs).To(BeEmpty())
	})

	It("downloads through the shared flow into a temporary directory", func() {
		ring.items[credentialKeychainKey] = make([]byte, 16)

		// The fake download produces no file, so decryption fails afterwards;
		// what matters here is the request the shared flow sent.
		Expect(execute("-b", "com.example.app", "--platform", "appletv", "--external-version-id", "7")).ToNot(Succeed())
		Expect(store.lookupInputs).To(HaveLen(1))
		Expect(store.lookupInputs[0].Platform).To(Equal(appstore.PlatformAppleTV))
		Expect(store.downloadInputs).To(HaveLen(1))
		Expect(store.downloadInputs[0].OutputPath).To(ContainSubstring("foulplay-get-"))
		Expect(store.downloadInputs[0].ExternalVersionID).To(Equal("7"))
		Expect(store.downloadInputs[0].Platform).To(Equal(appstore.PlatformAppleTV))
	})
})

type fakeKeychain struct {
	items map[string][]byte
	gets  []string
}

func (f *fakeKeychain) Get(key string) ([]byte, error) {
	f.gets = append(f.gets, key)

	data, ok := f.items[key]
	if !ok {
		return nil, keyring.ErrKeyNotFound
	}

	return data, nil
}

func (f *fakeKeychain) Set(key string, data []byte) error {
	f.items[key] = data

	return nil
}

func (f *fakeKeychain) Remove(key string) error {
	delete(f.items, key)

	return nil
}
