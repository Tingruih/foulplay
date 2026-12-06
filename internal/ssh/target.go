package ssh

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

// DefaultTimeout bounds one ssh attempt, connection included.
const DefaultTimeout = 120 * time.Second

// Options are the parts of a connection that come from the program rather
// than from the configuration.
type Options struct {
	// StateDirectory holds the private temporary copy of ssh_config
	// (normally ~/.foulplay/state). Required when Config.SSHConfig is set.
	StateDirectory string
	// SSHPath is the ssh executable; empty means "ssh" from PATH.
	SSHPath string
	// Timeout bounds each ssh attempt; zero means DefaultTimeout.
	Timeout time.Duration
}

func (o Options) sshPath() string {
	if o.SSHPath == "" {
		return "ssh"
	}

	return o.SSHPath
}

func (o Options) timeout() time.Duration {
	if o.Timeout <= 0 {
		return DefaultTimeout
	}

	return o.Timeout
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

// args returns ssh's arguments: options, destination, then extra (the
// remote command, already quoted for the remote shell).
func (t *target) args(extra ...string) []string {
	args := make([]string, 0, len(t.options)+1+len(extra))
	args = append(args, t.options...)
	args = append(args, t.destination)

	return append(args, extra...)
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
