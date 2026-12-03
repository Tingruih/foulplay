package cmd

import (
	"os"
	"path/filepath"

	"github.com/Tingruih/foulplay/internal/fphome"
	"github.com/Tingruih/foulplay/pkg/util/operatingsystem"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("State directory", func() {
	var home string

	BeforeEach(func() {
		home = GinkgoT().TempDir()
	})

	It("always uses ~/.foulplay/state, ignoring XDG variables", func() {
		GinkgoT().Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))
		GinkgoT().Setenv("XDG_DATA_HOME", filepath.Join(home, "xdg-data"))

		got, err := prepareStateDirectory(operatingsystem.New(), home)
		Expect(err).ToNot(HaveOccurred())
		Expect(got).To(Equal(filepath.Join(home, fphome.DirectoryName, StateDirectoryName)))
		Expect(got).To(BeADirectory())
		Expect(filepath.Join(home, "xdg-state")).ToNot(BeAnExistingFile())
		Expect(filepath.Join(home, "xdg-data")).ToNot(BeAnExistingFile())

		info, err := os.Stat(got)
		Expect(err).ToNot(HaveOccurred())
		Expect(info.Mode().Perm()).To(Equal(os.FileMode(0700)))
	})

	It("does not touch a legacy ~/.ipatool directory", func() {
		legacy := filepath.Join(home, ".ipatool")
		Expect(os.MkdirAll(legacy, 0700)).To(Succeed())

		_, err := prepareStateDirectory(operatingsystem.New(), home)
		Expect(err).ToNot(HaveOccurred())
		Expect(legacy).To(BeADirectory())
	})

	It("rejects a file at the state directory path", func() {
		Expect(os.MkdirAll(filepath.Join(home, fphome.DirectoryName), 0700)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(home, fphome.DirectoryName, StateDirectoryName), nil, 0600)).To(Succeed())

		_, err := prepareStateDirectory(operatingsystem.New(), home)
		Expect(err).To(HaveOccurred())
	})
})
