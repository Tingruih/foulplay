package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/Tingruih/foulplay/pkg/log"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Decrypt command", func() {
	testdata := filepath.Join("..", "pkg", "fairplay", "decrypt", "testdata")

	var (
		logs  *bytes.Buffer
		input string
	)

	BeforeEach(func() {
		previous := dependencies
		DeferCleanup(func() { dependencies = previous })

		logs = &bytes.Buffer{}
		dependencies.Logger = log.NewLogger(log.Args{Writer: logs})

		data, err := os.ReadFile(filepath.Join(testdata, "synthetic.ipa"))
		Expect(err).NotTo(HaveOccurred())

		input = filepath.Join(GinkgoT().TempDir(), "App_1.0.ipa")
		Expect(os.WriteFile(input, data, 0o600)).To(Succeed())
	})

	run := func(args ...string) error {
		cmd := decryptCmd()
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})

		return cmd.Execute()
	}

	lastEvent := func() map[string]any {
		lines := strings.Split(strings.TrimSpace(logs.String()), "\n")

		var event map[string]any
		Expect(json.Unmarshal([]byte(lines[len(lines)-1]), &event)).To(Succeed())

		return event
	}

	It("writes <input>.decrypted.ipa next to the input by default", func() {
		Expect(run(input, "--credential", filepath.Join(testdata, "credential.bin"))).To(Succeed())

		output := filepath.Join(filepath.Dir(input), "App_1.0.decrypted.ipa")
		Expect(output).To(BeAnExistingFile())

		event := lastEvent()
		Expect(event).To(HaveKeyWithValue("success", true))
		Expect(event).To(HaveKeyWithValue("output", output))
		Expect(event).To(HaveKeyWithValue("binaries", BeNumerically("==", 2)))
		Expect(event).To(HaveKeyWithValue("pages", BeNumerically("==", 7)))
		Expect(strings.Count(logs.String(), "decrypted ")).To(Equal(2), "one progress event per binary")
	})

	It("honours --output", func() {
		output := filepath.Join(GinkgoT().TempDir(), "nested", "out.ipa")

		Expect(run(input, "-c", filepath.Join(testdata, "credential.bin"), "-o", output)).To(Succeed())
		Expect(output).To(BeAnExistingFile())
	})

	It("requires a credential", func() {
		Expect(run(input)).To(MatchError(ContainSubstring("--credential")))
	})

	It("rejects a credential file of the wrong size", func() {
		bad := filepath.Join(GinkgoT().TempDir(), "bad.bin")
		Expect(os.WriteFile(bad, []byte("short"), 0o600)).To(Succeed())

		Expect(run(input, "-c", bad)).To(MatchError(ContainSubstring("exactly 16 bytes")))
	})

	It("requires exactly one IPA", func() {
		Expect(run("-c", filepath.Join(testdata, "credential.bin"))).To(HaveOccurred())
	})
})
