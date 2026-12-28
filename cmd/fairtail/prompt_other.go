//go:build !linux && !darwin

package main

import (
	"bufio"
	"context"
	"os"

	"golang.org/x/term"
)

func terminalLine(ctx context.Context, hidden bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		if hidden {
			password, err := term.ReadPassword(fd)
			defer clear(password)
			done <- result{string(password), err}
			return
		}
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		done <- result{line, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-done:
		return r.line, r.err
	}
}
