package ssh

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ChunkSize caps every transfer over the tunnel. The usbmux tunnel wedges
// once a single transfer passes about 128 KiB, so files are written in
// pieces of at most 64 KiB and joined on the device, where the join is a
// local write that never crosses usbmux.
const ChunkSize = 64 * 1024

// WriteFile writes data to path on the device, mode 0600, replacing any
// existing file. Data travels on ssh's stdin, never through a file on this
// machine. Larger data is written as <path>.partNNNNNN pieces and joined;
// either way path only ever holds a complete file, checked by size.
func (c *Client) WriteFile(ctx context.Context, path string, data []byte) error {
	if path == "" {
		return errors.New("write device file: empty path")
	}

	quoted := ShellQuote(path)

	if len(data) <= ChunkSize {
		// Writing a piece again after a retried 255 just rewrites it.
		output, err := c.RunWithInput(ctx, "umask 077; cat > "+quoted+".tmp && mv -f "+quoted+".tmp "+quoted+" && wc -c < "+quoted, data)
		if err != nil {
			return fmt.Errorf("write device file %s: %w", path, err)
		}

		return checkSize(path, output, len(data))
	}

	pieces := (len(data) + ChunkSize - 1) / ChunkSize
	parts := make([]string, pieces)

	for index := range pieces {
		start := index * ChunkSize
		end := min(start+ChunkSize, len(data))
		parts[index] = ShellQuote(fmt.Sprintf("%s.part%06d", path, index))

		if _, err := c.RunWithInput(ctx, "umask 077; cat > "+parts[index], data[start:end]); err != nil {
			c.removeParts(ctx, quoted, parts[:index+1])

			return fmt.Errorf("write device file %s: piece %d of %d: %w", path, index+1, pieces, err)
		}
	}

	// Name every piece instead of globbing, so pieces left over from an
	// earlier, interrupted write can never be joined in.
	list := strings.Join(parts, " ")
	join := "umask 077; cat " + list + " > " + quoted + ".tmp && mv -f " + quoted + ".tmp " + quoted +
		" && rm -f " + list + " && wc -c < " + quoted

	output, err := c.Run(ctx, join)
	if err != nil {
		c.removeParts(ctx, quoted, parts)

		return fmt.Errorf("write device file %s: join pieces: %w", path, err)
	}

	return checkSize(path, output, len(data))
}

// ReadFile returns the contents of path on the device. It reads with one
// cat, so keep it to small files (well under 128 KiB).
func (c *Client) ReadFile(ctx context.Context, path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("read device file: empty path")
	}

	data, err := c.Run(ctx, "cat "+ShellQuote(path))
	if err != nil {
		return nil, fmt.Errorf("read device file %s: %w", path, err)
	}

	return data, nil
}

// cleanupTimeout bounds removeParts, which still runs after ctx is
// cancelled.
const cleanupTimeout = 15 * time.Second

// removeParts deletes the pieces and the join file after a failed write,
// best effort. It names them instead of globbing: the device's login shell
// may be zsh, where a glob that matches nothing aborts the whole command.
func (c *Client) removeParts(ctx context.Context, quotedPath string, parts []string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	_, _ = c.Run(ctx, "rm -f "+quotedPath+".tmp "+strings.Join(parts, " "))
}

func checkSize(path string, output []byte, want int) error {
	got, err := strconv.Atoi(strings.TrimSpace(string(output)))
	if err != nil {
		return fmt.Errorf("write device file %s: unexpected size report %q", path, strings.TrimSpace(string(output)))
	}

	if got != want {
		return fmt.Errorf("write device file %s: device has %d bytes, sent %d", path, got, want)
	}

	return nil
}
