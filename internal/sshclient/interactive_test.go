package sshclient

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestInteractiveTrust(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		missing, changed, approve, fail bool
	}{
		{name: "append", approve: true},
		{name: "create", missing: true, approve: true},
		{name: "deny"},
		{name: "deny missing", missing: true},
		{name: "prompt error", approve: true, fail: true},
		{name: "changed", changed: true, approve: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, nil)
			path := filepath.Join(t.TempDir(), "ssh", "known_hosts")
			s.cfg.KnownHostsFiles = []string{path}
			before := "# existing comment"
			if tc.changed {
				before = knownhosts.Line([]string{s.addr}, signer(t, privateKey(t)).PublicKey())
			}
			if !tc.missing {
				if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(before), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				before = ""
			}
			calls := 0
			s.cfg.TrustUnknownHost = func(addr string, remote net.Addr, key ssh.PublicKey) (bool, error) {
				calls++
				if addr != s.addr || remote.String() != s.addr || !bytes.Equal(key.Marshal(), s.hostKey.Marshal()) {
					t.Error("wrong host or key")
				}
				if tc.fail {
					return true, errors.New("cancelled")
				}
				return tc.approve, nil
			}
			c, err := Dial(t.Context(), s.cfg)
			if calls != 0 && tc.changed || calls != 1 && !tc.changed {
				t.Fatalf("trust called %d times", calls)
			}
			data, readErr := os.ReadFile(path)
			if !tc.approve || tc.changed || tc.fail {
				if err == nil {
					c.Close()
					t.Fatal("unexpected connection")
				}
				if tc.missing {
					if !os.IsNotExist(readErr) {
						t.Fatal("created known_hosts")
					}
				} else if readErr != nil || string(data) != before {
					t.Fatal("changed known_hosts")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			if !bytes.Equal(c.HostKey().Marshal(), s.hostKey.Marshal()) {
				t.Fatal("wrong proof pin")
			}
			if before != "" {
				before += "\n"
			}
			want := before + knownhosts.Line([]string{knownhosts.Normalize(s.addr)}, s.hostKey) + "\n"
			if readErr != nil || string(data) != want {
				t.Fatalf("got %q, %v", data, readErr)
			}
			for name, mode := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
				info, err := os.Stat(name)
				if err != nil || info.Mode().Perm() != mode {
					t.Fatalf("wrong permissions on %s", name)
				}
			}
			s.cfg.TrustUnknownHost = nil
			s.dial(t)
		})
	}
}

func TestPasswordFallback(t *testing.T) {
	for _, name := range []string{"valid key", "rejected key", "no key", "stale socket", "keyboard", "echo", "wrong password"} {
		t.Run(name, func(t *testing.T) {
			s := configuredServer(t, nil, func(cfg *ssh.ServerConfig) {
				if name != "keyboard" && name != "echo" {
					cfg.PasswordCallback = func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
						if string(p) != "secret" {
							return nil, errors.New("denied")
						}
						return nil, nil
					}
				}
				cfg.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
					answers, err := challenge("", "", []string{"Password: "}, []bool{name == "echo"})
					if err != nil || len(answers) != 1 || answers[0] != "secret" {
						return nil, errors.New("denied")
					}
					if name == "keyboard" {
						answers, err = challenge("", "PAM notice", nil, nil)
						if err != nil || len(answers) != 0 {
							return nil, errors.New("failed PAM notice")
						}
					}
					return nil, nil
				}
			})
			switch name {
			case "valid key":
			case "stale socket":
				t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "missing"))
				s.cfg.IdentityFile = ""
			case "no key":
				s.cfg.IdentityFile = ""
			default:
				s.cfg.IdentityFile = identityFile(t, privateKey(t))
			}
			calls := 0
			s.cfg.PromptPassword = func(string) (string, error) {
				calls++
				if name == "wrong password" {
					return "invalid", nil
				}
				return "secret", nil
			}
			c, err := Dial(t.Context(), s.cfg)
			if c != nil {
				c.Close()
			}
			if (err != nil) != (name == "echo" || name == "wrong password") {
				t.Fatalf("unexpected dial result %v", err)
			}
			want := 1
			if name == "valid key" || name == "echo" {
				want = 0
			}
			if calls != want {
				t.Fatalf("got %d prompts, want %d", calls, want)
			}
		})
	}
}

func TestNoInteractiveCertificateTrust(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	cfg := Config{KnownHostsFiles: []string{path}, TrustUnknownHost: func(string, net.Addr, ssh.PublicKey) (bool, error) {
		t.Fatal("prompted for certificate")
		return true, nil
	}}
	verify, _, err := cfg.verifier(t.Context(), "example.org:22")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify("example.org:22", &net.TCPAddr{}, &ssh.Certificate{CertType: ssh.HostCert, Key: signer(t, privateKey(t)).PublicKey()}); err == nil {
		t.Fatal("accepted certificate")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created known_hosts")
	}
}

func TestTrustGuards(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known_hosts")
	key := signer(t, privateKey(t)).PublicKey()
	line := knownhosts.Line([]string{"example.org"}, key)
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg := Config{KnownHostsFiles: []string{path}, TrustUnknownHost: func(string, net.Addr, ssh.PublicKey) (bool, error) { cancel(); return true, nil }}
	verify, _, err := cfg.verifier(ctx, "Example.org:22")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify("Example.org:22", &net.TCPAddr{}, signer(t, privateKey(t)).PublicKey()); err == nil || ctx.Err() != nil {
		t.Fatal("mixed-case mismatch reached trust prompt")
	}
	if err := verify("other.org:22", &net.TCPAddr{}, key); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != line {
		t.Fatal("modified known_hosts")
	}
}

func TestMixedCaseKnownHosts(t *testing.T) {
	key := signer(t, privateKey(t)).PublicKey()
	other := signer(t, privateKey(t)).PublicKey()
	path := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{"Example.org"}, key)
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"Example.org:22", "example.org:22"} {
		cfg := Config{KnownHostsFiles: []string{path}}
		verify, _, err := cfg.verifier(t.Context(), addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := verify(addr, &net.TCPAddr{}, key); err != nil {
			t.Fatal(err)
		}
		cfg.TrustUnknownHost = func(string, net.Addr, ssh.PublicKey) (bool, error) {
			t.Fatal("prompted for changed key")
			return true, nil
		}
		verify, _, err = cfg.verifier(t.Context(), addr)
		if err != nil {
			t.Fatal(err)
		}
		var mismatch *knownhosts.KeyError
		if err := verify(addr, &net.TCPAddr{}, other); !errors.As(err, &mismatch) || len(mismatch.Want) != 1 || mismatch.Want[0].Filename != path {
			t.Fatalf("expected mismatch for %s, got %v", addr, err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != line {
		t.Fatal("changed known_hosts")
	}
}
