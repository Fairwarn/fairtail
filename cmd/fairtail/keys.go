package main

import (
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

var errNoPublicKey = errors.New("no SSH public key found. Supply --pubkey FILE_OR_KEY")

func findPublicKey(identity string) (string, error) {
	if identity != "" {
		path := identity + ".pub"
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return path, err
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("%w: %v", errNoPublicKey, err)
	}
	for _, name := range []string{"id_ed25519.pub", "id_rsa.pub"} {
		path := filepath.Join(home, ".ssh", name)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return path, err
		}
	}
	return "", errNoPublicKey
}

func offerKey(ctx context.Context, out io.Writer) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".ssh")
	path := filepath.Join(dir, "id_ed25519")
	if _, err := os.Lstat(path); err == nil {
		return "", errors.New("refusing to overwrite ~/.ssh/id_ed25519. Supply --pubkey")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	fmt.Fprint(out, "No SSH public key found at ~/.ssh/id_ed25519.pub. Generate a new unencrypted Ed25519 keypair there? [y/N]: ")
	reply, err := terminalLine(ctx, false)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(reply)) {
	case "y", "yes":
	default:
		return "", errNoPublicKey
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", err
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := writeNewKey(path, pem.EncodeToMemory(block), 0600); err != nil {
		return "", err
	}
	if err := writeNewKey(path+".pub", ssh.MarshalAuthorizedKey(key), 0644); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	return path + ".pub", nil
}

func writeNewKey(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err = file.Chmod(mode); err == nil {
		_, err = file.Write(data)
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
