//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Keep canonical input and signal handling enabled. Poll for a complete line
// so a cancelled prompt never leaves a reader competing for the terminal.
func terminalLine(ctx context.Context, hidden bool) (string, error) {
	fd := int(os.Stdin.Fd())
	if hidden {
		state, err := unix.IoctlGetTermios(fd, getTermios)
		if err != nil {
			return "", err
		}
		quiet := *state
		quiet.Lflag &^= unix.ECHO | unix.ECHONL
		quiet.Lflag |= unix.ICANON | unix.ISIG
		if err := unix.IoctlSetTermios(fd, setTermios, &quiet); err != nil {
			return "", err
		}
		defer unix.IoctlSetTermios(fd, flushTermios, state)
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var line strings.Builder
	var buf [1024]byte
	defer clear(buf[:])
	for ctx.Err() == nil {
		n, err := unix.Poll(poll, 50)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			continue
		}
		n, err = os.Stdin.Read(buf[:])
		if err != nil {
			return "", err
		}
		line.Write(buf[:n])
		if n > 0 && buf[n-1] == '\n' {
			return strings.TrimSuffix(line.String(), "\n"), ctx.Err()
		}
	}
	return "", ctx.Err()
}
