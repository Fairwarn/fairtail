package sshclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Run the same shell command a Linux SSH server receives. Only use this
// handler with the test's generated client key and temporary file paths.
func shell(t *testing.T, ch ssh.Channel, command string, stdin io.Reader) uint32 {
	cmd := exec.CommandContext(t.Context(), "sh", "-c", command)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, ch, ch.Stderr()
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Errorf("start shell: %v", err)
			return 1
		}
		return uint32(exit.ExitCode())
	}
	return 0
}

func TestRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		return shell(t, ch, command, ch)
	}).dial(t)

	arg := "spaces ' \" ; $(echo expanded) `echo expanded`\nnext"
	got, err := c.Run(t.Context(), "printf", "<%s>", arg, "")
	if err != nil || got != (Result{Stdout: "<" + arg + "><>"}) {
		t.Fatalf("literal arguments: %+v, %v", got, err)
	}
	got, err = c.Run(t.Context(), "sh", "-c", "printf out; printf err >&2; exit 17")
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || got != (Result{Stdout: "out", Stderr: "err", ExitCode: 17}) {
		t.Fatalf("nonzero exit: %+v, %v", got, err)
	}
}

func TestMissingExitStatus(t *testing.T) {
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		io.WriteString(ch, "partial output")
		ch.Close() // Close before the server can send exit-status.
		return 0
	}).dial(t)
	got, err := c.Run(t.Context(), "interrupted")
	var missing *ssh.ExitMissingError
	if !errors.As(err, &missing) || got.ExitCode != -1 || got.Stdout != "partial output" {
		t.Fatalf("missing exit status: %+v, %v", got, err)
	}
}

func TestCommandTimeoutOverride(t *testing.T) {
	s := startServer(t, func(ssh.Channel, string) uint32 { return 0 })
	s.cfg.CommandTimeout = time.Nanosecond
	c := s.dial(t)
	ctx, cancel := WithCommandTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := c.Run(ctx, "longer"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(t.Context(), "normal"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestCommandCancellation(t *testing.T) {
	for _, name := range []string{"cancel", "deadline", "configured timeout"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			defer close(release)
			s := startServer(t, func(ch ssh.Channel, command string) uint32 {
				if name == "cancel" {
					cancel()
				}
				select {
				case <-release:
				case <-time.After(3 * time.Second):
					t.Error("command did not stop")
				}
				return 0
			})
			want := context.DeadlineExceeded
			if name == "configured timeout" {
				s.cfg.CommandTimeout = 100 * time.Millisecond
			}
			c := s.dial(t)
			switch name {
			case "cancel":
				want = context.Canceled
			case "deadline":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			got, err := c.Run(ctx, "blocked")
			if !errors.Is(err, want) || got.ExitCode != -1 {
				t.Fatalf("want %v, got %+v, %v", want, got, err)
			}
		})
	}
}

func TestRejectBeforeSession(t *testing.T) {
	// A zero Client has no connection. Any attempt to open a session fails the test.
	var c Client
	for _, argv := range [][]string{nil, {""}, {"echo", "a\x00b"}} {
		if _, err := c.Run(t.Context(), argv...); err == nil {
			t.Errorf("accepted command %q", argv)
		}
	}
	for _, path := range []string{
		"", "/", "a", "../a", "/../a", "/a/..", "/a/./b", "/a//b", "/a/", "/a\nb", "/a\rb",
		"/a b", "/a\x00", "/a;b", "/a|b", "/a&b", "/a>b", "/$a", "/$(id)", "/`id`", "/a'b", "/a*", "/a\\b",
	} {
		if err := c.WriteFile(t.Context(), path, nil, 0644, true); err == nil {
			t.Errorf("accepted path %q", path)
		}
	}
	if err := c.WriteFile(t.Context(), "/etc/config", nil, os.ModeSetuid|0755, true); err == nil {
		t.Error("accepted special file mode")
	}
	for _, path := range []string{"/etc/key", "/runtime/key"} {
		if err := c.WriteSecretFile(t.Context(), path, nil, 0600, false); err == nil {
			t.Errorf("accepted secret path %q", path)
		}
	}
	for _, path := range []string{"/run/../etc/key", "/run/", "/run/key\n"} {
		err := c.WriteSecretFile(t.Context(), path, nil, 0600, false)
		if err == nil || !strings.Contains(err.Error(), "invalid remote file path") {
			t.Errorf("expected local path error for %q, got %v", path, err)
		}
	}
	if err := c.WriteSecretFile(t.Context(), "/run/key", nil, 0644, false); err == nil {
		t.Error("accepted readable secret")
	}
}

func TestWriteFile(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("installation script targets GNU coreutils")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, ".config-1")
	old := filepath.Join(dir, "old")
	if err := os.WriteFile(old, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(old, path); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("literal ' \" $(echo changed) `echo changed`\n\x00"), 4096)
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		if strings.Contains(command, "literal") {
			t.Error("content passed on command line")
		}
		return shell(t, ch, command, ch)
	}).dial(t)
	if err := c.WriteFile(t.Context(), path, content, 0640, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("file contents changed, read error %v", err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0640 {
		t.Fatalf("expected regular file with mode 0640, got %v, %v", info, err)
	}
	if got, err := os.ReadFile(old); err != nil || string(got) != "original" {
		t.Fatalf("followed destination symlink: %q, %v", got, err)
	}
}

func TestTruncatedWrite(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("installation script targets GNU coreutils")
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "config")
	if err := os.WriteFile(name, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		return shell(t, ch, command, io.LimitReader(ch, 2))
	}).dial(t)
	if err := c.WriteFile(t.Context(), name, []byte("replacement"), 0600, false); err == nil {
		t.Fatal("truncated stream succeeded")
	}
	if got, err := os.ReadFile(name); err != nil || string(got) != "original" {
		t.Fatalf("destination changed: %q, %v", got, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("temporary file left behind: %v, %v", entries, err)
	}
}

func TestWriteFileStderr(t *testing.T) {
	const reason = "sudo: a password is required"
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		io.Copy(io.Discard, ch)
		io.WriteString(ch.Stderr(), reason+strings.Repeat("x", 128*1024)+"tail")
		return 1
	}).dial(t)
	err := c.WriteFile(t.Context(), "/etc/config", []byte("value"), 0644, true)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || !strings.Contains(err.Error(), reason) ||
		len(err.Error()) > maxStderr+100 || strings.Contains(err.Error(), "tail") {
		t.Fatal("expected exit error with bounded stderr")
	}
}

func TestSecretFile(t *testing.T) {
	const secret = "sensitive-test-value"
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		if !strings.HasPrefix(command, "'sudo' '-n' '--' 'sh'") ||
			!strings.Contains(command, "'/run/key' '0600'") || strings.Contains(command, secret) {
			t.Error("unexpected secret command")
		}
		data, err := io.ReadAll(ch)
		if err != nil || string(data) != secret {
			t.Error("missing secret on stdin")
		}
		// Even a server that echoes stdin in every response must not leak it.
		ch.Write(data)
		ch.Stderr().Write(data)
		ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Signal            string
			CoreDumped        bool
			Message, Language string
		}{"TERM", false, string(data), "en"}))
		return 1
	}).dial(t)
	err := c.WriteSecretFile(t.Context(), "/run/key", []byte(secret), 0600, true)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatal("expected a redacted error")
	}
}

func TestRunStream(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	c := startServer(t, func(ch ssh.Channel, command string) uint32 {
		io.WriteString(ch, "out")
		io.WriteString(ch.Stderr(), "err")
		select {
		case <-release:
		case <-time.After(5 * time.Second):
			t.Error("stream stalled")
		}
		return 0
	}).dial(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var out, diag bytes.Buffer
	seen := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		done <- c.RunStream(ctx, io.MultiWriter(&out, streamNotice(seen)), io.MultiWriter(&diag, streamNotice(seen)), "stream")
	}()
	for range 2 {
		select {
		case <-seen:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || out.String() != "out" || diag.String() != "err" {
		t.Fatal(err, &out, &diag)
	}
}

type streamNotice chan string

func (ch streamNotice) Write(p []byte) (int, error) { ch <- string(p); return len(p), nil }

type cancelOnOutput struct {
	cancel context.CancelFunc
	buffer bytes.Buffer
}

func (w *cancelOnOutput) Write(p []byte) (int, error) {
	w.cancel()
	// Leave the copier active while the cancellation callback closes SSH.
	time.Sleep(10 * time.Millisecond)
	return w.buffer.Write(p)
}

func TestRunStreamWaitsForFirstWriteOnCancel(t *testing.T) {
	c := startServer(t, func(ch ssh.Channel, _ string) uint32 {
		io.WriteString(ch, "first")
		return 0
	}).dial(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &cancelOnOutput{cancel: cancel}
	err := c.RunStream(ctx, out, io.Discard, "stream")
	if !errors.Is(err, context.Canceled) || out.buffer.String() != "first" {
		t.Fatal(err, out.buffer.String())
	}
}
