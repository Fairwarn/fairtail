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
	if len(argv) == 0 || argv[0] == "" {
		return Result{ExitCode: -1}, errors.New("missing SSH command")
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, 0) {
			return Result{ExitCode: -1}, errors.New("SSH arguments cannot contain NUL")
		}
	}
	var stdout, stderr strings.Builder
	err := c.execute(ctx, argv, nil, &stdout, &stderr)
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

// SSH exec takes a single shell command. Quote every word for the remote
// POSIX shell, including empty strings and embedded single quotes.
func shellCommand(argv []string) string {
	words := make([]string, len(argv))
	for i, arg := range argv {
		words[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(words, " ")
}

func (c *Client) execute(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if c.timeout > 0 {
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
		err = session.Run(shellCommand(argv))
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

// WriteFile installs a regular file in an existing, trusted directory.
func (c *Client) WriteFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool) error {
	if !filePath.MatchString(remotePath) || path.Clean(remotePath) != remotePath {
		return errors.New("invalid remote file path")
	}
	if mode != mode.Perm() {
		return errors.New("invalid remote file permissions")
	}

	argv := []string{"sh", "-c", installFile, "sh", remotePath, fmt.Sprintf("%04o", mode), strconv.Itoa(len(content))}
	if useSudo {
		argv = append([]string{"sudo", "-n", "--"}, argv...)
	}
	return c.execute(ctx, argv, bytes.NewReader(content), io.Discard, io.Discard)
}

// WriteSecretFile restricts secrets to /run and suppresses even server-supplied
// error text. The caller must remove the file immediately after use.
func (c *Client) WriteSecretFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, useSudo bool) error {
	if !strings.HasPrefix(remotePath, "/run/") || mode != 0600 {
		return errors.New("secret files require a path under /run and mode 0600")
	}
	err := c.WriteFile(ctx, remotePath, content, mode, useSudo)
	if err == nil || err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	return errors.New("could not install secret file")
}
