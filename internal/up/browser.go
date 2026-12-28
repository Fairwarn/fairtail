package up

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Fairwarn/fairtail/internal/sshclient"
)

var loginURL = regexp.MustCompile(`^https://login\.tailscale\.com/a/[A-Za-z0-9_-]+$`)

// Keep stdout and stderr framing separate. Never echo remote text.
type loginLines struct {
	line     []byte
	overflow bool
	show     func(string)
}

func (l *loginLines) Write(p []byte) (int, error) {
	for _, c := range p {
		switch {
		case c == '\n':
			l.flush()
		case len(l.line) >= 8192:
			l.overflow = true
		default:
			l.line = append(l.line, c)
		}
	}
	return len(p), nil
}

func (l *loginLines) flush() {
	line := string(l.line)
	l.line = l.line[:0]
	skip := l.overflow
	l.overflow = false
	if skip || strings.IndexFunc(line, func(r rune) bool { return r != '\t' && !unicode.IsPrint(r) }) >= 0 {
		return
	}
	for _, word := range strings.Fields(line) {
		if loginURL.MatchString(word) {
			l.show(word)
			return
		}
	}
}

func (b *bootstrap) browserLogin(ctx context.Context) error {
	runner, ok := b.host.runner.(interface {
		RunStream(context.Context, io.Writer, io.Writer, ...string) error
	})
	if !ok {
		return errors.New("browser login requires streaming SSH")
	}
	timeout := max(5*time.Minute, b.SSH.CommandTimeout)
	ctx, cancel := sshclient.WithCommandTimeout(ctx, timeout)
	defer cancel()
	args := []string{"tailscale", "up", "--timeout=" + timeout.String()}
	if b.Tag != "" {
		args = append(args, "--advertise-tags="+b.Tag)
	}
	if b.host.sudo {
		args = append([]string{"sudo", "-n", "--"}, args...)
	}
	var once sync.Once
	show := func(url string) {
		once.Do(func() {
			fmt.Fprintf(b.out, "Open this link in your browser and click Connect:\n  %s\nIf your tailnet requires device approval, approve this node in the Tailscale admin console.\n", url)
		})
	}
	stdout, stderr := loginLines{show: show}, loginLines{show: show}
	err := runner.RunStream(ctx, &stdout, &stderr, args...)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("Tailscale browser login timed out: %w. Retry with a longer --timeout", context.DeadlineExceeded)
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if err != nil {
		return errors.New("tailscale up failed")
	}
	stdout.flush()
	stderr.flush()
	return nil
}
