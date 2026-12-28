package sshclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Runner is the remote work needed by check and up.
type Runner interface {
	Run(ctx context.Context, argv ...string) (Result, error)
	WriteFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool) error
	WriteSecretFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool) error
}

var _ Runner = (*Client)(nil)

type Result struct {
	Stdout, Stderr string
	ExitCode       int // -1 when no exit status was received.
}

// Run executes a program with literal arguments. A nonzero exit returns both
// the captured output and an *ssh.ExitError.
func (c *Client) Run(ctx context.Context, argv ...string) (Result, error) {
	var stdout, stderr strings.Builder
	err := c.RunStream(ctx, &stdout, &stderr, argv...)
	result := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		result.ExitCode = -1
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			result.ExitCode = exit.ExitStatus()
		}
	}
	return result, err
}

// RunStream writes each stream as it arrives. The writers run concurrently.
func (c *Client) RunStream(ctx context.Context, stdout, stderr io.Writer, argv ...string) error {
	if len(argv) == 0 || argv[0] == "" {
		return errors.New("missing SSH command")
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, 0) {
			return errors.New("SSH arguments cannot contain NUL")
		}
	}
	return c.execute(ctx, argv, nil, stdout, stderr)
}

// SSH exec takes a single shell command. Quote every word for the remote
// POSIX shell, including empty strings and embedded single quotes.
func shellCommand(argv []string) string {
	words := make([]string, len(argv))
	for i, arg := range argv {
		words[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(words, " ")
}

type commandTimeoutKey struct{}

// WithCommandTimeout overrides the connection's default for a single
// operation. An earlier deadline on the parent context still wins.
func WithCommandTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithValue(ctx, commandTimeoutKey{}, true), timeout)
}

func (c *Client) execute(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if c.timeout > 0 && ctx.Value(commandTimeoutKey{}) == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Opening a session and waiting for an exec reply can also block.
	stop := context.AfterFunc(ctx, func() { c.Close() })
	session, err := c.conn.NewSession()
	if err == nil {
		session.Stdin, session.Stdout, session.Stderr = stdin, stdout, stderr
		err = session.Start(shellCommand(argv))
		if err == nil {
			// Request termination before disconnecting. Bound the wait even
			// when the server stops reading SSH requests.
			if stop() {
				stop = context.AfterFunc(ctx, func() {
					fallback := time.AfterFunc(time.Second, func() { c.Close() })
					defer fallback.Stop()
					_ = session.Signal(ssh.SIGTERM)
					c.Close()
				})
			}
			// Even if the first cancellation callback is already closing
			// the connection, join both output copiers before returning.
			err = session.Wait()
		}
		session.Close()
	}
	if !stop() {
		return ctx.Err()
	}
	return err
}

var filePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

// Keep the temporary file beside the destination for atomic replacement.
// An interrupted stream can look like EOF, so check its length before mv.
const installFile = `set -eu
umask 077
tmp=$(mktemp -- "$1.XXXXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
test "$(wc -c < "$tmp")" -eq "$3"
chmod "$2" "$tmp"
mv -fT -- "$tmp" "$1"`

func validateFile(remotePath string, mode os.FileMode) error {
	if !filePath.MatchString(remotePath) || path.Clean(remotePath) != remotePath {
		return errors.New("invalid remote file path")
	}
	if mode != mode.Perm() {
		return errors.New("invalid remote file permissions")
	}
	return nil
}

func (c *Client) install(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool, stderr io.Writer) error {
	argv := []string{"sh", "-c", installFile, "sh", remotePath, fmt.Sprintf("%04o", mode), strconv.Itoa(len(content))}
	if useSudo {
		argv = append([]string{"sudo", "-n", "--"}, argv...)
	}
	return c.execute(ctx, argv, bytes.NewReader(content), io.Discard, stderr)
}

const maxStderr = 1024

// Drain the entire stream even when the diagnostic prefix is full.
type stderrPrefix []byte

func (s *stderrPrefix) Write(p []byte) (int, error) {
	*s = append(*s, p[:min(len(p), maxStderr-len(*s))]...)
	return len(p), nil
}

// WriteFile installs a regular file in an existing, trusted directory.
func (c *Client) WriteFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool) error {
	if err := validateFile(remotePath, mode); err != nil {
		return err
	}
	var stderr stderrPrefix
	err := c.install(ctx, remotePath, content, mode, useSudo, &stderr)
	if err != nil && len(stderr) > 0 {
		return fmt.Errorf("install %s: %w: %q", remotePath, err, bytes.TrimSpace(stderr))
	}
	return err
}

// WriteSecretFile restricts secrets to /run and suppresses even server-supplied
// error text. Remove the file immediately after use. If the connection drops
// or the command is canceled, mv may already have completed. Redial and remove
// the secret path on these errors as well.
func (c *Client) WriteSecretFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool) error {
	if err := validateFile(remotePath, mode); err != nil {
		return err
	}
	if !strings.HasPrefix(remotePath, "/run/") || mode != 0600 {
		return errors.New("secret files require a path under /run and mode 0600")
	}
	err := c.install(ctx, remotePath, content, mode, useSudo, io.Discard)
	if err == nil || err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	return errors.New("could not install secret file")
}
