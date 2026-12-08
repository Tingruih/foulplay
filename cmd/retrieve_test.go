package cmd

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Tingruih/foulplay/internal/ssh"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// runLocal runs a device script with the local /bin/sh, the same way
// runScript runs it on the device, and returns its exit status and stderr.
func runLocal(script string) (int, string) {
	var stderr bytes.Buffer

	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Stderr = &stderr

	err := cmd.Run()

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stderr.String()
	}

	Expect(err).ToNot(HaveOccurred())

	return 0, stderr.String()
}

var _ = Describe("Device step scripts", func() {
	It("runs every step and exits 0 when all succeed", func() {
		marker := filepath.Join(GinkgoT().TempDir(), "ran")
		steps := []deviceStep{
			{what: "first", command: "true"},
			{what: "second", command: "touch " + ssh.ShellQuote(marker)},
		}

		code, _ := runLocal(stepScript(steps))
		Expect(code).To(BeZero())
		Expect(marker).To(BeAnExistingFile())
	})

	It("stops at the first failing step with that step's status and stderr", func() {
		marker := filepath.Join(GinkgoT().TempDir(), "ran")
		steps := []deviceStep{
			{what: "first", command: "true"},
			{what: "second", command: "echo 'cp: disk full' >&2; false"},
			{what: "third", command: "touch " + ssh.ShellQuote(marker)},
		}

		code, stderr := runLocal(stepScript(steps))
		Expect(code).To(Equal(firstStepStatus + 1))
		Expect(stderr).To(Equal("cp: disk full\n"))
		Expect(marker).ToNot(BeAnExistingFile())
	})

	It("does not run a command appended after a failed step", func() {
		marker := filepath.Join(GinkgoT().TempDir(), "restarted")
		steps := []deviceStep{{what: "copy", command: "false"}}

		// Mirrors deployInject: the restart line comes after the steps.
		code, _ := runLocal(stepScript(steps) + "\ntouch " + ssh.ShellQuote(marker) + " || true")
		Expect(code).To(Equal(firstStepStatus))
		Expect(marker).ToNot(BeAnExistingFile())
	})

	It("demonstrates the old bug: a trailing || true hid a failed copy", func() {
		code, _ := runLocal("false && true 2>/dev/null || true")
		Expect(code).To(BeZero())
	})

	Describe("stepError", func() {
		steps := []deviceStep{
			{what: "find the TweakInject directory", command: "ls -d /x", hint: "is ElleKit installed?"},
			{what: "copy the helper dylib to /x/fp_retrieve.dylib", command: "cp a b"},
		}

		It("names the failed step, the device's error and the hint", func() {
			cause := &ssh.ExitError{Code: firstStepStatus, Stderr: "ls: /x: No such file or directory\n"}
			err := stepError(steps, cause)

			Expect(err).To(MatchError("find the TweakInject directory: ls: /x: No such file or directory (is ElleKit installed?)"))
			Expect(errors.Is(err, cause)).To(BeTrue())
		})

		It("says so when the failed step printed nothing", func() {
			err := stepError(steps, &ssh.ExitError{Code: firstStepStatus + 1})
			Expect(err).To(MatchError("copy the helper dylib to /x/fp_retrieve.dylib: failed with exit status 11 and no error output"))
		})

		It("leaves ssh failures and unknown statuses unchanged", func() {
			sshFailure := &ssh.ExitError{Code: 255, Stderr: "Connection reset"}
			Expect(stepError(steps, sshFailure)).To(BeIdenticalTo(sshFailure))

			outOfRange := &ssh.ExitError{Code: firstStepStatus + len(steps)}
			Expect(stepError(steps, outOfRange)).To(BeIdenticalTo(outOfRange))

			timeout := errors.New("device command timed out after 2m0s")
			Expect(stepError(steps, timeout)).To(BeIdenticalTo(timeout))
		})
	})

	Describe("installSteps", func() {
		It("installs exactly the files cleanupDevice removes", func() {
			script := stepScript(installSteps())
			Expect(script).To(ContainSubstring(ssh.ShellQuote(tweakDylib)))
			Expect(script).To(ContainSubstring(ssh.ShellQuote(tweakPlist)))
			Expect(script).ToNot(ContainSubstring("killall"))
		})

		It("reports a missing TweakInject directory as the first step, with a hint", func() {
			if _, err := os.Stat(tweakDir); err == nil {
				Skip(tweakDir + " exists on this machine")
			}

			steps := installSteps()
			code, stderr := runLocal(stepScript(steps))
			Expect(code).To(Equal(firstStepStatus))

			err := stepError(steps, &ssh.ExitError{Code: code, Stderr: stderr})
			Expect(err.Error()).To(HavePrefix("find the TweakInject directory: ls: " + tweakDir))
			Expect(err.Error()).To(HaveSuffix("(is ElleKit (tweak injection) installed and the jailbreak active?)"))
			Expect(strings.Count(err.Error(), "\n")).To(BeZero())
		})
	})
})
