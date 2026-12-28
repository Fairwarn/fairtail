package sshclient

import (
	"bytes"
	"errors"
	"net"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// knownhosts.New only accepts paths. Give it private, short-lived copies
// for files with mixed-case patterns, preserving line numbers and markers.
func loadKnownHosts(files []string) (ssh.HostKeyCallback, error) {
	paths := slices.Clone(files)
	originals := make(map[string]string)
	for i, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		changed := false
		for line := range bytes.Lines(data) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			if line[0] == '@' {
				end := bytes.IndexAny(line, " \t")
				if end < 0 {
					continue
				}
				line = bytes.TrimSpace(line[end:])
			}
			end := bytes.IndexAny(line, " \t")
			if end <= 0 || line[0] == '|' {
				continue
			}
			for j, c := range line[:end] {
				if c >= 'A' && c <= 'Z' {
					line[j] = c + 'a' - 'A'
					changed = true
				}
			}
		}
		if !changed {
			continue
		}
		f, err := os.CreateTemp("", "fairtail-known-hosts-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		paths[i] = f.Name()
		originals[f.Name()] = path
	}
	check, err := knownhosts.New(paths...)
	if err != nil || len(originals) == 0 {
		return check, err
	}
	// Algorithm selection reads authority markers from the original file.
	return func(addr string, remote net.Addr, key ssh.PublicKey) error {
		err := check(addr, remote, key)
		var mismatch *knownhosts.KeyError
		if errors.As(err, &mismatch) {
			for i, entry := range mismatch.Want {
				if path, ok := originals[entry.Filename]; ok {
					mismatch.Want[i].Filename = path
				}
			}
		}
		return err
	}, nil
}
