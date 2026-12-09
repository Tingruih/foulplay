package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Retry policy for exit status 255. Every ssh over a usbmux ProxyCommand
// opens a fresh tunnel, and under rapid reconnection usbmux intermittently
// resets a brand-new connection before the remote command runs. The resets
// come in bursts, so back off: 1.5 s, 3 s, 6 s, 8 s, 8 s.
const (
	retries      = 5
	firstBackoff = 1500 * time.Millisecond
	maxBackoff   = 8 * time.Second
)

// waitDelay bounds how long Run waits for a ProxyCommand child that keeps
// ssh's output pipes open after ssh itself was killed.
const waitDelay = 5 * time.Second

// ExitError is a remote command, or ssh itself, exiting non-zero.
// Code 255 is ssh's own failure (connection, authentication, tunnel).
type ExitError struct {
	Code   int
	Stderr string
	// Problem is set for an ssh failure that retrying cannot fix, such as
	// a refused login or an unknown host key: what went wrong and how to
	// fix it. Such failures are returned at once, without retrying.
	Problem string
	// Attempts is how many times the command was run: more than 1 when
	// exit 255 was retried.
	Attempts int
}

func (e *ExitError) Error() string {
	if e.Problem != "" {
		return e.Problem
	}

	status := fmt.Sprintf("exit %d", e.Code)
	if e.Attempts > 1 {
		status = fmt.Sprintf("exit %d on all %d attempts", e.Code, e.Attempts)
	}

	message := strings.TrimSpace(e.Stderr)
	if message == "" {
		return fmt.Sprintf("device command failed (%s)", status)
	}

	return fmt.Sprintf("device command failed (%s): %s", status, message)
}

// Client runs commands on the device with the system ssh.
type Client struct {
	target *target
}

// Open prepares a Client for config. It does not connect, except that for
// the default connection it checks that something listens on
// 127.0.0.1:2222, so a missing USB tunnel fails at once with a hint
// instead of after every retry. Close the Client to remove the temporary
// ssh_config copy.
func Open(config Config, opts Options) (*Client, error) {
	if config.SSHAlias == "" {
		address := net.JoinHostPort(DefaultHost, strconv.Itoa(DefaultPort))

		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			return nil, fmt.Errorf("nothing is listening on %s; start the USB tunnel (for example \"iproxy %d 22\") or set ssh_alias with \"foulplay config\"", address, DefaultPort)
		}
		_ = conn.Close()
	}

	target, err := newTarget(config, opts)
	if err != nil {
		return nil, err
	}

	return &Client{target: target}, nil
}

// Close removes the temporary ssh_config copy. The Client must not be used
// afterwards.
func (c *Client) Close() error {
	return c.target.close()
}

// Run runs command in the device's login shell and returns its stdout. A
// non-zero exit is an *ExitError. Exit 255 is retried with backoff (see
// retries), so a command that itself exits 255, or a connection that drops
// mid-command, may run more than once: keep commands idempotent. ssh
// failures that retrying cannot fix (see connectionProblem) are not
// retried.
func (c *Client) Run(ctx context.Context, command string) ([]byte, error) {
	return c.run(ctx, command, nil)
}

// RunWithInput is Run with input sent to the command's stdin. Keep input
// under ChunkSize: the usbmux tunnel wedges on larger single transfers.
func (c *Client) RunWithInput(ctx context.Context, command string, input []byte) ([]byte, error) {
	return c.run(ctx, command, input)
}

func (c *Client) run(ctx context.Context, command string, input []byte) ([]byte, error) {
	backoff := firstBackoff

	for attempt := 1; ; attempt++ {
		stdout, err := c.attempt(ctx, command, input)

		var exitErr *ExitError
		if !errors.As(err, &exitErr) {
			return stdout, err
		}

		exitErr.Attempts = attempt

		if exitErr.Code != 255 || exitErr.Problem != "" || attempt > retries {
			return stdout, err
		}

		if err := sleepContext(ctx, backoff); err != nil {
			return nil, err
		}

		backoff = min(backoff*2, maxBackoff)
	}
}

func (c *Client) attempt(ctx context.Context, command string, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()

	var stdout, stderr bytes.Buffer

	cmd := exec.CommandContext(ctx, sshExecutable, c.target.args(command)...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = waitDelay

	// Without input ssh's stdin is /dev/null. That alone would not keep ssh
	// off the terminal: its prompts open /dev/tty, which BatchMode (see
	// target.args) turns off.
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}

	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}

	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("device command timed out after %s", attemptTimeout)
		}

		return nil, ctx.Err()
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		failure := &ExitError{Code: exitErr.ExitCode(), Stderr: stderr.String()}
		if failure.Code == 255 {
			failure.Problem = c.target.connectionProblem(failure.Stderr)
		}

		return stdout.Bytes(), failure
	}

	return nil, fmt.Errorf("run %s: %w", sshExecutable, err)
}

// ShellQuote quotes s as one word for a POSIX shell.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
