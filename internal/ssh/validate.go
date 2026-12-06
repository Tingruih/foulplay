package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Check asks the system ssh whether config works as written: that
// ssh_config parses, and that ssh_alias matches a Host block in it (or in
// ~/.ssh/config when there is no ssh_config). It runs `ssh -G`, which
// resolves the configuration without connecting.
//
// The default connection has nothing to check and always passes.
func Check(ctx context.Context, config Config, opts Options) error {
	if config.SSHAlias == "" {
		return config.validate()
	}

	target, err := newTarget(config, opts)
	if err != nil {
		return err
	}
	defer target.close() //nolint:errcheck

	ctx, cancel := context.WithTimeout(ctx, opts.timeout())
	defer cancel()

	var stderr bytes.Buffer

	// -v makes ssh name every Host block it applies, which is the only way
	// to tell "matched ipad" from "matched nothing": for an unknown Host
	// ssh -G succeeds and prints defaults.
	cmd := exec.CommandContext(ctx, opts.sshPath(), append([]string{"-G", "-v"}, target.args()...)...)
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		message := describeSSHConfigErrors(stderr.String(), target.configFile)
		if message == "" {
			message = err.Error()
		}

		return errors.New(message)
	}

	if !matchedHost(stderr.String()) {
		if config.SSHConfig != "" {
			return fmt.Errorf("ssh_alias %q matches no Host in ssh_config", config.SSHAlias)
		}

		return fmt.Errorf("ssh_alias %q matches no Host in ~/.ssh/config", config.SSHAlias)
	}

	return nil
}

// matchedHost reports whether ssh -G -v applied a Host block other than
// "Host *".
func matchedHost(debug string) bool {
	const marker = "Applying options for "

	for _, line := range strings.Split(debug, "\n") {
		_, pattern, found := strings.Cut(line, marker)
		if found && strings.TrimSpace(pattern) != "*" {
			return true
		}
	}

	return false
}

// describeSSHConfigErrors keeps ssh's error lines, dropping -v debug
// output and naming the temporary copy "ssh_config" so line numbers read
// as lines of the ssh_config setting.
func describeSSHConfigErrors(stderr, configFile string) string {
	var lines []string

	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "debug") || strings.HasPrefix(line, "OpenSSH_") {
			continue
		}

		if configFile != "" {
			line = strings.ReplaceAll(line, configFile, "ssh_config")
		}

		lines = append(lines, line)
	}

	return strings.Join(lines, "\n")
}
