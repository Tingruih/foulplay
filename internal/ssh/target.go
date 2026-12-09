package ssh

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// sshExecutable is the system OpenSSH client, looked up in PATH.
const sshExecutable = "ssh"

// attemptTimeout bounds one ssh attempt, connection included.
const attemptTimeout = 120 * time.Second

// Options are the parts of a connection that come from the program rather
// than from the configuration.
type Options struct {
	// StateDirectory holds the private temporary copy of ssh_config
	// (normally ~/.foulplay/state). Required when Config.SSHConfig is set.
	StateDirectory string
}

// target is a Config turned into ssh arguments. When the Config carries
// ssh_config text, target owns a temporary file that close removes.
type target struct {
	options     []string // before the destination: -F <file> or -p <port>
	destination string   // the alias, or user@host
	configFile  string   // temporary ssh_config copy, if any
}

func newTarget(config Config, opts Options) (*target, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}

	if config.SSHAlias == "" {
		return &target{
			options:     []string{"-p", strconv.Itoa(DefaultPort)},
			destination: DefaultUser + "@" + DefaultHost,
		}, nil
	}

	if config.SSHConfig == "" {
		return &target{destination: config.SSHAlias}, nil
	}

	if opts.StateDirectory == "" {
		return nil, errors.New("a state directory is required to use ssh_config")
	}

	// CreateTemp opens the file 0600 inside the 0700 state directory.
	file, err := os.CreateTemp(opts.StateDirectory, "ssh_config-*")
	if err != nil {
		return nil, fmt.Errorf("write ssh_config: %w", err)
	}

	text := config.SSHConfig
	if text[len(text)-1] != '\n' {
		text += "\n"
	}

	_, writeErr := file.WriteString(text)
	closeErr := file.Close()

	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(file.Name())

		return nil, fmt.Errorf("write ssh_config: %w", err)
	}

	return &target{
		options:     []string{"-F", file.Name()},
		destination: config.SSHAlias,
		configFile:  file.Name(),
	}, nil
}

// batchMode stops ssh from asking anything. Without it ssh opens /dev/tty
// for a password, a key passphrase or an unknown host key even though its
// stdin is not the terminal: foulplay would hang until attemptTimeout, and
// killing ssh mid-prompt leaves the terminal with echo off. A command-line
// -o wins over ssh_config, so this is the one option foulplay always sets.
var batchMode = []string{"-o", "BatchMode=yes"}

// args returns ssh's arguments: BatchMode, the options, the destination,
// then extra (the remote command, already quoted for the remote shell).
func (t *target) args(extra ...string) []string {
	args := make([]string, 0, len(batchMode)+len(t.options)+1+len(extra))
	args = append(args, batchMode...)
	args = append(args, t.options...)
	args = append(args, t.destination)

	return append(args, extra...)
}

// manualCommand is the command a person would type to run tool (ssh or
// ssh-copy-id) against this target, so that they can answer the prompts
// foulplay never answers. The temporary ssh_config copy is gone by the time
// they read it, so that case names the setting instead of the file.
func (t *target) manualCommand(tool string) string {
	if t.configFile != "" {
		return tool + " -F <a file holding your ssh_config setting> " + t.destination
	}

	return strings.Join(append(append([]string{tool}, t.options...), t.destination), " ")
}

// close removes the temporary ssh_config copy, if there is one.
func (t *target) close() error {
	if t.configFile == "" {
		return nil
	}

	err := os.Remove(t.configFile)
	t.configFile = ""

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove temporary ssh_config: %w", err)
	}

	return nil
}
