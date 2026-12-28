package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Fairwarn/fairtail/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

var upArgs = []string{"root@example.org", "--user", "ops", "--tag", "tag:web", "--pubkey", publicKey}

func TestUpUsage(t *testing.T) {
	const secret = "hidden-test-key"
	t.Setenv("FAIRTAIL_TS_AUTHKEY", secret)
	var out, diag bytes.Buffer
	if run([]string{"up", "--help"}, &out, &diag) != 0 || !strings.Contains(out.String(), "--auth-key-file") {
		t.Fatal(&out, &diag)
	}
	for _, extra := range [][]string{
		{"--auth-key", secret}, {"--auth-key=" + secret}, {"--port", secret}, {"--auth-key-file", ""}, {"--auth-key-file", filepath.Join(t.TempDir(), "missing")},
		{"--user", "root"}, {"--tag", "tag:"}, {"--admin", "autogroup:admin"}, {"--test-src", ""}, {"--allow-public-tcp", "22"}, {"--port", "2222", "--allow-public-tcp", "2222"},
		{"--port", "0"}, {"--port", "65536"}, {"--timeout", "-1s"}, {"--rollback", "0s"}, {"--rollback", "14s"}, {"extra"},
	} {
		out.Reset()
		diag.Reset()
		code := runUp(slices.Concat(upArgs, extra), &out, &diag, func(context.Context, sshclient.Config) (sshclient.Runner, error) {
			t.Fatal("unexpected connection")
			return nil, nil
		})
		if code != 2 || diag.Len() == 0 || strings.Contains(out.String()+diag.String(), secret) {
			t.Error("unsafe usage error", code)
		}
	}
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "")
	for _, target := range []string{"", "root@bad host", "root@example.org"} {
		if code := run(slices.Concat([]string{"up", target}, upArgs[1:]), &out, &diag); code != 2 {
			t.Error(target, code)
		}
	}
}

type upRunner struct {
	t       *testing.T
	deleted bool
}

func (r *upRunner) Run(ctx context.Context, args ...string) (sshclient.Result, error) {
	cmd := strings.Join(args, " ")
	if strings.Contains(cmd, "hidden-") {
		r.t.Fatal("secret in command")
	}
	var out string
	switch {
	case strings.Contains(cmd, "apt-get "):
		deadline, ok := ctx.Deadline()
		if left := time.Until(deadline); !ok || left > 5*time.Second || left < 4*time.Second {
			r.t.Fatal("explicit timeout ignored", left)
		}
	case cmd == "id -u":
		out = "0"
	case cmd == "cat /etc/os-release":
		out = "ID=debian\nVERSION_ID=12"
	case strings.Contains(cmd, "fairtail-rollback.timer"):
		out = "clear"
	case strings.HasSuffix(cmd, "firewalld.service"):
		out = "inactive"
	case strings.Contains(cmd, "echo present"):
		out = "absent"
	case cmd == "rm -f -- /run/fairtail-ts.authkey":
		r.deleted = true
	case cmd == "tailscale ip -4":
		out = "100.64.0.12"
	}
	return sshclient.Result{Stdout: out, Stderr: "hidden-file-key"}, nil
}
func (r *upRunner) WriteFile(_ context.Context, path string, data []byte, mode os.FileMode, sudo bool) error {
	if strings.Contains(string(data), "hidden-") || strings.Contains(path, "rollback") {
		r.t.Fatal(path)
	}
	return nil
}
func (r *upRunner) WriteSecretFile(_ context.Context, path string, data []byte, mode os.FileMode, sudo bool) error {
	if string(data) != "hidden-file-key" {
		r.t.Fatal("wrong secret source")
	}
	return nil
}

func TestUpFlagsAndFailures(t *testing.T) {
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "hidden-env-key")
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte("hidden-file-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := slices.Concat(upArgs, []string{"--auth-key-file", file, "--identity", "id", "--known-hosts", "public", "--tailscale-known-hosts", "tailnet", "--timeout", "5s", "--port", "2222", "--allow-public-tcp", "80,443", "--admin", "autogroup:admin", "--test-src", "ops@example.org"})
	for _, want := range []int{1, 2} {
		var out, diag bytes.Buffer
		r := &upRunner{t: t}
		code := runUpTerminal(args, &out, &diag, func(_ context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
			if cfg.IdentityFile != "id" || cfg.Port != 2222 || cfg.DialTimeout != 5*time.Second || cfg.CommandTimeout != cfg.DialTimeout {
				t.Fatal(cfg)
			}
			if cfg.User == "root" {
				if cfg.Host != "example.org" || !slices.Equal(cfg.KnownHostsFiles, []string{"public"}) {
					t.Fatal(cfg)
				}
				if want == 1 {
					return r, nil
				}
			} else if cfg.User != "ops" || cfg.Host != "100.64.0.12" || !slices.Equal(cfg.KnownHostsFiles, []string{"tailnet"}) {
				t.Fatal(cfg)
			}
			return nil, errors.New("verification failed hidden-file-key")
		}, false)
		if code != want || strings.Contains(diag.String()+out.String(), "hidden-") {
			t.Error("unexpected exit or secret disclosure", code)
		}
		if want == 1 && (!r.deleted || !strings.Contains(diag.String(), "Public SSH and firewall were not changed.")) {
			t.Error("failed first proof")
		}
	}
}

func TestUpTerminalGating(t *testing.T) {
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "test-key")
	identity, pub := testProofIdentity(t)
	for _, tty := range []bool{false, true} {
		for _, flag := range []string{"", "--known-hosts", "--initial-host-key-file"} {
			args := slices.Concat(upArgs, []string{"--identity", identity})
			args[len(upArgs)-1] = pub
			var files []string
			if flag != "" {
				args = append(args, flag, "public")
				files = []string{"public"}
			}
			var out bytes.Buffer
			called := false
			runUpTerminal(args, &out, &out, func(_ context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
				called = true
				if (cfg.PromptPassword != nil) != tty || (cfg.TrustUnknownHost != nil) != (tty && flag == "") || !slices.Equal(cfg.KnownHostsFiles, files) {
					t.Fatalf("tty=%t flag=%s: %+v", tty, flag, cfg)
				}
				return nil, errors.New("stop")
			}, tty)
			if !called {
				t.Fatal(out.String())
			}
		}
	}
}

func testProofIdentity(t *testing.T) (string, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return path, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
}
