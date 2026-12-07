package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Tingruih/foulplay/internal/ssh"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// errorHeaderPrefix starts the lines `foulplay config` puts at the top of
// the file when validation fails; they are removed before the next check.
const errorHeaderPrefix = "# foulplay: "

func configCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "config",
		Short: "Edit the device configuration in your editor",
		Long: `Open ~/.foulplay/config.yaml in $VISUAL, $EDITOR or vim. When the editor
exits the configuration is checked with the system ssh; if it is invalid the
errors are added to the top of the file and the editor opens again. Saving an
empty file (or one with only comments) cancels without changing anything.

Without a configuration foulplay connects with "ssh -p 2222 root@127.0.0.1".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			interactive, _ := cmd.Context().Value(interactiveKey).(bool)
			if !interactive || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
				path, _ := ssh.ConfigPath()

				return fmt.Errorf("\"foulplay config\" needs an interactive terminal; edit %s directly instead", path)
			}

			return editConfig(cmd)
		},
	}
}

func editConfig(cmd *cobra.Command) error {
	path, err := ssh.ConfigPath()
	if err != nil {
		return err
	}

	stateDirectory, err := prepareStateDirectory(dependencies.OS, dependencies.Machine.HomeDirectory())
	if err != nil {
		return err
	}

	original, err := os.ReadFile(path)
	exists := err == nil

	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}

	content := original
	if !exists {
		content = []byte(ssh.ExampleConfig)
	}

	// The editor works on a private copy; the real file is only ever
	// replaced by a checked one.
	draft, err := os.CreateTemp(stateDirectory, "config-*.yaml")
	if err != nil {
		return fmt.Errorf("create draft: %w", err)
	}

	draftPath := draft.Name()
	_ = draft.Close()

	defer os.Remove(draftPath) //nolint:errcheck

	for {
		if err := os.WriteFile(draftPath, content, 0o600); err != nil {
			return fmt.Errorf("write draft: %w", err)
		}

		if err := runEditor(draftPath); err != nil {
			return err
		}

		edited, err := os.ReadFile(draftPath)
		if err != nil {
			return fmt.Errorf("read draft: %w", err)
		}

		edited = stripErrorHeader(edited)

		if !hasSettings(edited) {
			dependencies.Logger.Log().Str("path", path).Msg("empty configuration; nothing changed")

			return nil
		}

		if exists && bytes.Equal(edited, original) {
			dependencies.Logger.Log().Str("path", path).Msg("no changes")

			return nil
		}

		checkErr := checkConfig(cmd, edited, stateDirectory)
		if checkErr == nil {
			if err := replaceFile(path, edited); err != nil {
				return err
			}

			dependencies.Logger.Log().Str("path", path).Bool("success", true).Send()

			return nil
		}

		content = withErrorHeader(edited, checkErr)
	}
}

func checkConfig(cmd *cobra.Command, data []byte, stateDirectory string) error {
	config, err := ssh.ParseConfig(data)
	if err != nil {
		return err
	}

	return ssh.Check(cmd.Context(), config, ssh.Options{StateDirectory: stateDirectory})
}

// runEditor opens path in $VISUAL, $EDITOR or vim. The variable may carry
// arguments ("code --wait"), so it goes through sh like git does.
func runEditor(path string) error {
	editor := os.Getenv("VISUAL")
	if editor == "" {
		editor = os.Getenv("EDITOR")
	}

	if editor == "" {
		editor = "vim"
	}

	cmd := exec.Command("sh", "-c", editor+` "$1"`, editor, path)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("editor %q failed: %w", editor, err)
	}

	return nil
}

// hasSettings reports whether data has anything besides blank lines and
// comments.
func hasSettings(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			return true
		}
	}

	return false
}

func withErrorHeader(data []byte, checkErr error) []byte {
	var header strings.Builder

	for _, line := range strings.Split(strings.TrimSpace(checkErr.Error()), "\n") {
		header.WriteString(errorHeaderPrefix + "error: " + line + "\n")
	}

	header.WriteString(errorHeaderPrefix + "fix the configuration below and save, or empty the file to cancel\n")

	return append([]byte(header.String()), data...)
}

func stripErrorHeader(data []byte) []byte {
	for bytes.HasPrefix(data, []byte(errorHeaderPrefix)) {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			return nil
		}

		data = data[end+1:]
	}

	return data
}

// replaceFile writes data next to path and renames it into place, so path
// is never left half-written. The file is 0600 in a 0700 directory.
func replaceFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", directory, err)
	}

	temporary, err := os.CreateTemp(directory, ".config-*.yaml")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	name := temporary.Name()

	_, writeErr := temporary.Write(data)
	syncErr := temporary.Sync()
	closeErr := temporary.Close()

	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = os.Remove(name)

		return fmt.Errorf("write %s: %w", path, err)
	}

	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)

		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}
