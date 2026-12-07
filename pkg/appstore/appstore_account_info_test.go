package appstore

import (
	"errors"
	"fmt"

	"github.com/Tingruih/foulplay/pkg/keychain"
	"github.com/byteness/keyring"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.uber.org/mock/gomock"
)

var _ = Describe("AppStore (AccountInfo)", func() {
	var (
		ctrl         *gomock.Controller
		appstore     AppStore
		mockKeychain *keychain.MockKeychain
	)

	BeforeEach(func() {
		ctrl = gomock.NewController(GinkgoT())
		mockKeychain = keychain.NewMockKeychain(ctrl)
		appstore = NewAppStore(Args{
			Keychain: mockKeychain,
		})
	})

	AfterEach(func() {
		ctrl.Finish()
	})

	When("keychain returns valid data", func() {
		const (
			testEmail = "test-email"
			testName  = "test-name"
		)

		BeforeEach(func() {
			mockKeychain.EXPECT().
				Get("account").
				Return([]byte(fmt.Sprintf("{\"email\": \"%s\", \"name\": \"%s\"}", testEmail, testName)), nil)
		})

		It("returns output", func() {
			out, err := appstore.AccountInfo()
			Expect(err).ToNot(HaveOccurred())
			Expect(out.Account.Email).To(Equal(testEmail))
			Expect(out.Account.Name).To(Equal(testName))
		})
	})

	When("keychain returns error", func() {
		BeforeEach(func() {
			mockKeychain.EXPECT().
				Get("account").
				Return([]byte{}, errors.New(""))
		})

		It("returns wrapped error", func() {
			_, err := appstore.AccountInfo()
			Expect(err).To(HaveOccurred())
		})
	})

	When("no account is stored", func() {
		BeforeEach(func() {
			mockKeychain.EXPECT().
				Get("account").
				Return(nil, fmt.Errorf("failed to get item: %w", keyring.ErrKeyNotFound))
		})

		It("returns a not-signed-in error that still wraps the not-found error", func() {
			_, err := appstore.AccountInfo()
			Expect(err).To(MatchError(ErrNotSignedIn))
			Expect(errors.Is(err, keyring.ErrKeyNotFound)).To(BeTrue())
			Expect(err.Error()).To(ContainSubstring("run 'foulplay auth login' first"))
		})
	})

	When("keychain returns invalid data", func() {
		BeforeEach(func() {
			mockKeychain.EXPECT().
				Get("account").
				Return([]byte("..."), nil)
		})

		It("fails to unmarshall JSON data", func() {
			_, err := appstore.AccountInfo()
			Expect(err).To(HaveOccurred())
		})
	})
})
