package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func signer(t *testing.T, key any) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *testServer) setKnownHosts(t *testing.T, text string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(file, []byte(text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s.cfg.KnownHostsFiles = []string{file}
}

func TestHostKeyAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, ec := signer(t, rsaKey), signer(t, ecKey)
	t.Run("unknown host prefers Ed25519", func(t *testing.T) {
		s := startServer(t, nil, r, ec)
		s.setKnownHosts(t, "")
		var got string
		s.cfg.TrustUnknownHost = func(_ string, _ net.Addr, key ssh.PublicKey) (bool, error) {
			got = key.Type()
			return true, nil
		}
		s.dial(t)
		if got != ssh.KeyAlgoED25519 {
			t.Fatalf("TrustUnknownHost received %q, want %q", got, ssh.KeyAlgoED25519)
		}
	})
	t.Run("Ed25519", func(t *testing.T) {
		startServer(t, nil, r, ec).dial(t)
	})
	for _, host := range []ssh.Signer{r, ec} {
		t.Run(host.PublicKey().Type(), func(t *testing.T) {
			s := startServer(t, nil, r, ec)
			hashed := knownhosts.HashHostname(knownhosts.Normalize(s.addr))
			s.setKnownHosts(t, knownhosts.Line([]string{hashed}, host.PublicKey()))
			client := s.dial(t)
			if !bytes.Equal(client.HostKey().Marshal(), host.PublicKey().Marshal()) {
				t.Fatal("wrong verified key")
			}
		})
	}
	for _, algo := range []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512} {
		t.Run(algo, func(t *testing.T) {
			restricted, err := ssh.NewSignerWithAlgorithms(r.(ssh.AlgorithmSigner), []string{algo})
			if err != nil {
				t.Fatal(err)
			}
			s := startServer(t, nil, restricted, ec)
			s.setKnownHosts(t, knownhosts.Line([]string{s.addr}, r.PublicKey()))
			client := s.dial(t)
			next := startServer(t, nil, restricted, ec)
			next.cfg.PinHostKey(client.HostKey())
			next.dial(t)
		})
	}
	t.Run("custom callback", func(t *testing.T) {
		s := startServer(t, nil, r, ec)
		s.cfg.HostKeyCallback = ssh.FixedHostKey(s.hostKey)
		s.cfg.HostKeyAlgorithms = []string{ssh.KeyAlgoED25519}
		s.dial(t)
	})
	t.Run("certificate authority", func(t *testing.T) {
		ca := signer(t, privateKey(t))
		cert := &ssh.Certificate{
			Key: ec.PublicKey(), CertType: ssh.HostCert,
			ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		host, err := ssh.NewCertSigner(cert, ec)
		if err != nil {
			t.Fatal(err)
		}
		s := startServer(t, nil, r, ec, host)
		s.cfg.TrustUnknownHost = func(string, net.Addr, ssh.PublicKey) (bool, error) {
			t.Error("prompted for trusted certificate")
			return false, nil
		}
		s.setKnownHosts(t, "# trusted signer\n@cert-authority "+knownhosts.Line([]string{s.addr}, ca.PublicKey()))
		s.dial(t)
	})
	for _, name := range []string{"wrong key", "removed algorithm"} {
		t.Run(name, func(t *testing.T) {
			extra := []ssh.Signer{r, ec}
			pinned := signer(t, privateKey(t))
			if name == "removed algorithm" {
				extra = nil
				pinned = r
			}
			s := startServer(t, nil, extra...)
			s.setKnownHosts(t, knownhosts.Line([]string{s.addr}, pinned.PublicKey()))
			_, err := Dial(t.Context(), s.cfg)
			if err == nil || !strings.Contains(err.Error(), "host key changed") ||
				!strings.Contains(err.Error(), ssh.FingerprintSHA256(s.hostKey)) {
				t.Fatalf("expected key mismatch, got %v", err)
			}
		})
	}
}

func TestKnownHosts(t *testing.T) {
	t.Run("default file", func(t *testing.T) {
		startServer(t, nil).dial(t)
	})
	t.Run("multiple files", func(t *testing.T) {
		s := startServer(t, nil)
		empty := filepath.Join(t.TempDir(), "empty")
		if err := os.WriteFile(empty, nil, 0600); err != nil {
			t.Fatal(err)
		}
		s.cfg.KnownHostsFiles = []string{empty, filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts")}
		s.dial(t)
	})
	for _, test := range []struct {
		name, want string
	}{
		{"unknown", "unknown host key"},
		{"mismatch", "host key changed"},
		{"missing", "load known_hosts"},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := startServer(t, nil)
			file := filepath.Join(t.TempDir(), "known_hosts")
			s.cfg.KnownHostsFiles = []string{file}
			var line string
			if test.name == "mismatch" {
				other, err := ssh.NewPublicKey(s.key.Public())
				if err != nil {
					t.Fatal(err)
				}
				line = knownhosts.Line([]string{s.addr}, other)
			}
			if test.name != "missing" {
				if err := os.WriteFile(file, []byte(line), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Dial(t.Context(), s.cfg)
			if err == nil || !strings.Contains(err.Error(), test.want) || !strings.Contains(err.Error(), file) {
				t.Fatalf("expected %q with file name, got %v", test.want, err)
			}
			if test.name != "missing" && !strings.Contains(err.Error(), ssh.FingerprintSHA256(s.hostKey)) {
				t.Fatalf("missing fingerprint: %v", err)
			}
		})
	}
}

func TestSocketAuthentication(t *testing.T) {
	for _, name := range []string{"socket only", "preferred seventh", "missing preference", "rejected identity", "identity first"} {
		t.Run(name, func(t *testing.T) {
			s := startServer(t, nil)
			s.cfg.HostKeyCallback = ssh.FixedHostKey(s.hostKey)
			s.cfg.KnownHostsFiles = []string{"missing"}
			ring := agent.NewKeyring()
			if name == "preferred seventh" {
				for range 6 {
					if err := ring.Add(agent.AddedKey{PrivateKey: privateKey(t)}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := ring.Add(agent.AddedKey{PrivateKey: s.key}); err != nil {
				t.Fatal(err)
			}
			socket := filepath.Join(t.TempDir(), "sock")
			t.Setenv("SSH_AUTH_SOCK", socket)
			switch name {
			case "preferred seventh":
				s.cfg.IdentityFile = ""
				s.cfg.PreferredPublicKey = signer(t, s.key).PublicKey()
			case "missing preference":
				s.cfg.IdentityFile = ""
				s.cfg.PreferredPublicKey = s.hostKey
			case "socket only":
				s.cfg.IdentityFile = ""
			case "rejected identity":
				s.cfg.IdentityFile = identityFile(t, privateKey(t))
			case "identity first":
				s.dial(t) // A valid identity must work even with a stale socket.
				return
			}
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err == nil {
					defer conn.Close()
					agent.ServeAgent(ring, conn)
				}
			}()
			s.dial(t)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("socket left open after authentication")
			}
		})
	}
}

func TestIdentityErrors(t *testing.T) {
	s := startServer(t, nil)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(s.key, "", []byte("test passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.cfg.IdentityFile, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Dial(t.Context(), s.cfg); err == nil || !strings.Contains(err.Error(), "ssh-add") {
		t.Fatalf("expected encrypted key guidance, got %v", err)
	}
	s.cfg.IdentityFile = ""
	if _, err := Dial(t.Context(), s.cfg); err == nil || !strings.Contains(err.Error(), "SSH_AUTH_SOCK") {
		t.Fatalf("expected missing key error, got %v", err)
	}
}

func TestHandshakeTimeout(t *testing.T) {
	// TCP connects, but the peer never sends its SSH version.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := Config{
		Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "ops",
		IdentityFile: identityFile(t, privateKey(t)), HostKeyCallback: ssh.FixedHostKey(nil),
		DialTimeout: 100 * time.Millisecond,
	}
	if _, err := Dial(t.Context(), cfg); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected handshake timeout, got %v", err)
	}
}

func TestRejectedIdentity(t *testing.T) {
	s := startServer(t, nil)
	s.cfg.IdentityFile = identityFile(t, privateKey(t))
	if _, err := Dial(t.Context(), s.cfg); err == nil || !strings.Contains(err.Error(), "publickey") {
		t.Fatalf("expected public key rejection, got %v", err)
	}
}

func TestDialCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Dial(ctx, Config{Host: "127.0.0.1", User: "ops"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}
