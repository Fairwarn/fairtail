package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

func TestKeyDiscovery(t *testing.T) {
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "test")
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(home, "custom")
	args := []string{"plan", "--user", "ops", "--identity", identity}
	var out, diag bytes.Buffer
	if code := run(args, &out, &diag); code != 2 || !strings.Contains(diag.String(), "--pubkey") {
		t.Fatal(code, &diag)
	}
	diag.Reset()
	if code := runUpTerminal([]string{"root@example.org", "--user", "ops"}, &out, &diag, nil, false); code != 2 || !strings.Contains(diag.String(), "--pubkey") {
		t.Fatal(code, &diag)
	}
	for _, path := range []string{filepath.Join(dir, "id_rsa.pub"), filepath.Join(dir, "id_ed25519.pub"), identity + ".pub"} {
		if err := os.WriteFile(path, []byte(publicKey), 0644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		diag.Reset()
		if code := run(args, &out, &diag); code != 0 || !strings.Contains(diag.String(), path) || !strings.Contains(out.String(), "--tag omitted") || strings.Contains(out.String(), "tagOwners") {
			t.Fatal(code, &out, &diag)
		}
	}
	if err := os.WriteFile(identity+".pub", []byte("invalid"), 0644); err != nil {
		t.Fatal(err)
	}
	if code := run(args, io.Discard, io.Discard); code != 2 {
		t.Fatal("accepted malformed key")
	}
	if code := run([]string{"acl", "snippet", "--admin", "group:ops"}, io.Discard, io.Discard); code != 2 {
		t.Fatal("accepted missing tag")
	}
}

func TestInteractiveKeys(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "test")
	dir := filepath.Join(home, ".ssh")
	path := filepath.Join(dir, "id_ed25519")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := offerKey(ctx, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()
	if _, err := io.WriteString(w, "y\ny\ny\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	var diag bytes.Buffer
	called := false
	dial := func(_ context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
		called = true
		if cfg.IdentityFile != path {
			t.Fatal(cfg.IdentityFile)
		}
		return nil, errors.New("stop after preflight")
	}
	args := []string{"root@example.org", "--user", "ops"}
	for _, extra := range [][]string{{"--user", "root"}, {"--tag", "bad"}, {"--admin", "bad"}, {"--allow-public-tcp", "22"}, {"--auth-key-file", filepath.Join(home, "missing")}} {
		diag.Reset()
		if code := runUpTerminal(append(args, extra...), io.Discard, &diag, dial, true); code != 2 || strings.Contains(diag.String(), "[y/N]") {
			t.Fatal(extra, &diag)
		}
	}
	diag.Reset()
	key, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if _, err = writer.WriteString("test-key"); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	runUpTerminal(append(args, "--auth-key-file", fmt.Sprintf("/dev/fd/%d", key.Fd())), io.Discard, &diag, dial, true)
	if !called || !strings.Contains(diag.String(), "unencrypted Ed25519") || !strings.Contains(diag.String(), "[y/N]") || !strings.Contains(diag.String(), path+".pub") {
		t.Fatal(&diag)
	}
	for file, mode := range map[string]os.FileMode{dir: 0700, path: 0600, path + ".pub": 0644} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal(file, info, err)
		}
	}
	private, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(private, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		t.Fatal("missing OpenSSH private key", err)
	}
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(path + ".pub")
	if err != nil || !bytes.Equal(public, ssh.MarshalAuthorizedKey(signer.PublicKey())) {
		t.Fatal("mismatched keypair", err)
	}
	called = false
	runUpTerminal(args, io.Discard, &diag, dial, false)
	if !called {
		t.Fatal(&diag)
	}
	// A login key without a .pub file must not displace the default proof key.
	login, _ := testProofIdentity(t)
	called = false
	diag.Reset()
	runUpTerminal(append(args, "--identity", login), io.Discard, &diag, func(_ context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
		called = true
		if cfg.IdentityFile != login {
			t.Fatal(cfg.IdentityFile)
		}
		return nil, errors.New("stop after preflight")
	}, true)
	if !called || !strings.Contains(diag.String(), path+".pub") {
		t.Fatal(&diag)
	}
	if err := os.Remove(path + ".pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := offerKey(t.Context(), io.Discard); err == nil || !strings.Contains(err.Error(), "overwrite") {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, private) {
		t.Fatal("private key changed")
	}
}
