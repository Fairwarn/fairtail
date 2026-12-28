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
	"github.com/Fairwarn/fairtail/internal/up"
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
	feedTerminal(t, "y\ny\ny\n")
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

func feedTerminal(t *testing.T, replies string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.WriteString(replies); err != nil {
		t.Fatal(err)
	}
	w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = old; r.Close() })
}

func TestGuidedUp(t *testing.T) {
	identity, pub := testProofIdentity(t)
	if err := os.WriteFile(identity+".pub", []byte(pub), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key, answer string
		tty, yes, dial    bool
		code              int
	}{
		{"browser", "", "yes\n", true, false, true, 2},
		{"decline", "", "n\n", true, false, false, 1},
		{"default", "secret", "\n", true, false, false, 1},
		{"script", "", "", false, false, false, 2},
		{"missing", "", "", true, true, false, 2},
		{"skip", "secret", "", true, true, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FAIRTAIL_TS_AUTHKEY", tc.key)
			feedTerminal(t, tc.answer)
			args := []string{"root@example.org", "--identity", identity}
			if tc.yes {
				args = append(args, "--yes")
			}
			var out bytes.Buffer
			called := false
			code := runUpTerminal(args, &out, &out, func(_ context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
				called = true
				if tc.yes && (cfg.PromptPassword != nil || cfg.TrustUnknownHost != nil) {
					t.Fatal("interactive SSH")
				}
				return nil, errors.New("stop")
			}, tc.tty)
			s := out.String()
			if called != tc.dial || code != tc.code || strings.Contains(s, "secret") || strings.Contains(s, "Proceed?") != (tc.tty && !tc.yes) {
				t.Fatal(code, s)
			}
			if tc.name == "browser" {
				for _, part := range []string{"Target: root@example.org", "Admin: ops", identity + ".pub", "Tailscale: browser login", "public port 22, with 75s auto-rollback", "Proceed? [y/N]: "} {
					if !strings.Contains(s, part) {
						t.Fatal(s)
					}
				}
			}
			if !tc.dial && code == 2 && !strings.Contains(s, "FAIRTAIL_TS_AUTHKEY") {
				t.Fatal(s)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(confirmUp(ctx, &bytes.Buffer{}, up.Options{}, true), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

func TestMissingCustomAuthKeyEnv(t *testing.T) {
	t.Setenv("MY_KEY", "")
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "unused")
	var diag bytes.Buffer
	code := runUpTerminal(slices.Concat(upArgs, []string{"--auth-key-env", "MY_KEY"}), &bytes.Buffer{}, &diag, nil, false)
	if code != 2 || !strings.Contains(diag.String(), "MY_KEY") || strings.Contains(diag.String(), "FAIRTAIL_TS_AUTHKEY") {
		t.Fatal(code, diag.String())
	}
}

func TestAuthKeyEnvRejectsRawKey(t *testing.T) {
	const secret = "tskey-auth-FAKE123"
	for _, tty := range []bool{false, true} {
		var out, diag bytes.Buffer
		code := runUpTerminal(slices.Concat(upArgs, []string{"--auth-key-env", secret}), &out, &diag, nil, tty)
		if code != 2 || !strings.Contains(diag.String(), "--auth-key-env requires a valid environment variable name") || strings.Contains(out.String()+diag.String(), secret) {
			t.Fatal("invalid environment name was accepted or disclosed")
		}
	}
}
