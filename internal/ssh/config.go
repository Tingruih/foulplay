package ssh

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Tingruih/foulplay/internal/fphome"
	"gopkg.in/yaml.v3"
)

// ConfigFileName is the configuration file inside ~/.foulplay.
const ConfigFileName = "config.yaml"

// The connection used when no ssh_alias is configured.
const (
	DefaultHost = "127.0.0.1"
	DefaultPort = 2222
	DefaultUser = "root"
)

// ExampleConfig is what `foulplay config` opens when there is no file yet.
// Everything is commented out, so saving it unchanged configures nothing.
const ExampleConfig = `# foulplay device configuration (~/.foulplay/config.yaml).
#
# With no settings foulplay runs: ssh -p 2222 root@127.0.0.1
# Start the USB tunnel yourself first, for example: iproxy 2222 22
#
# ssh_alias   The ssh_config Host to connect to. Without ssh_config it is
#             looked up in ~/.ssh/config, which is used as-is.
# ssh_config  Optional ssh_config(5) text used instead of ~/.ssh/config
#             (ssh -F). Add "Include ~/.ssh/config" to keep that file too.
#
# Passwords are not supported: use IdentityFile or ssh-agent.
#
# ssh_alias: ipad
# ssh_config: |
#   Host ipad
#     HostName 127.0.0.1
#     Port 2222
#     User root
#     ProxyCommand /opt/homebrew/bin/inetcat 22
#     IdentityFile ~/.ssh/ipad_ed25519
`

// Config is foulplay's device configuration.
type Config struct {
	// SSHAlias is the ssh_config Host to connect to; empty means the
	// default root@127.0.0.1:2222.
	SSHAlias string
	// SSHConfig is optional ssh_config(5) text used instead of
	// ~/.ssh/config. It requires SSHAlias.
	SSHConfig string
}

// IsDefault reports whether c configures nothing, so the default
// connection is used.
func (c Config) IsDefault() bool {
	return c.SSHAlias == "" && c.SSHConfig == ""
}

// ConfigPath returns ~/.foulplay/config.yaml without creating anything.
func ConfigPath() (string, error) {
	root, err := fphome.Root()
	if err != nil {
		return "", err
	}

	return filepath.Join(root, ConfigFileName), nil
}

// LoadConfig reads and parses the configuration at path. A missing file is
// not an error: it yields the zero Config, the default connection.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Config{}, nil
	}

	if err != nil {
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}

	config, err := ParseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}

	return config, nil
}

// aliasPattern keeps ssh_alias a plain Host name: no spaces, nothing ssh
// would read as an option, no user@ or :port.
var aliasPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// ParseConfig parses configuration text without touching the system. An
// empty document, or one that is only comments, is the zero Config.
// Unknown settings are errors, so a typo never silently falls back to the
// default connection.
func ParseConfig(data []byte) (Config, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))

	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return Config{}, nil
		}

		return Config{}, fmt.Errorf("invalid YAML: %w", err)
	}

	var extra yaml.Node
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("only one YAML document is allowed")
	}

	if len(document.Content) == 0 {
		return Config{}, nil
	}

	root := document.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return Config{}, nil
	}

	if root.Kind != yaml.MappingNode {
		return Config{}, fmt.Errorf("line %d: expected settings as \"key: value\" lines", root.Line)
	}

	var (
		config Config
		seen   = map[string]bool{}
	)

	for i := 0; i+1 < len(root.Content); i += 2 {
		key, value := root.Content[i], root.Content[i+1]

		if seen[key.Value] {
			return Config{}, fmt.Errorf("line %d: %s is set more than once", key.Line, key.Value)
		}
		seen[key.Value] = true

		var target *string

		switch key.Value {
		case "ssh_alias":
			target = &config.SSHAlias
		case "ssh_config":
			target = &config.SSHConfig
		case "password":
			return Config{}, fmt.Errorf("line %d: password is not supported; use IdentityFile in ssh_config or ssh-agent", key.Line)
		default:
			return Config{}, fmt.Errorf("line %d: unknown setting %q (supported: ssh_alias, ssh_config)", key.Line, key.Value)
		}

		switch {
		case value.Kind == yaml.ScalarNode && value.Tag == "!!null":
			// "ssh_alias:" with no value is the same as leaving it out.
		case value.Kind == yaml.ScalarNode:
			*target = value.Value
		default:
			return Config{}, fmt.Errorf("line %d: %s must be text", value.Line, key.Value)
		}
	}

	if err := config.validate(); err != nil {
		return Config{}, err
	}

	return config, nil
}

// validate checks the rules that need nothing but the values themselves.
func (c Config) validate() error {
	if c.SSHConfig != "" && c.SSHAlias == "" {
		return errors.New("ssh_config needs ssh_alias to name the Host to connect to")
	}

	if c.SSHAlias != "" && !aliasPattern.MatchString(c.SSHAlias) {
		return fmt.Errorf("ssh_alias %q must be a plain Host name (letters, digits, '.', '_', '-')", c.SSHAlias)
	}

	return nil
}
