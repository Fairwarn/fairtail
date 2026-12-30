package sshclient

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"
)

func TestSaveVerifiedHostKey(t *testing.T) {
	const ip = "100.64.0.12"
	key := signer(t, privateKey(t)).PublicKey()
	other := signer(t, privateKey(t)).PublicKey()
	entry := func(host string) string { return knownhosts.Line([]string{host}, key) }
	hash := knownhosts.HashHostname(ip)
	otherHash := knownhosts.HashHostname("100.64.0.13")
	original := "@cert-authority " + knownhosts.Line([]string{"*.Example.org"}, other) + "\n" + entry(otherHash)
	for _, tc := range []struct {
		name, host    string
		port          int
		before, after string
		refuse        bool
	}{
		{"append", ip, 22, original, original + "\n" + entry(ip) + "\n", false},
		{"port", ip, 2222, entry(ip), entry(ip) + "\n" + entry("[100.64.0.12]:2222") + "\n", false},
		{"hashed", ip, 22, entry(hash), entry(hash), false},
		{"mixed case", "Server.example.org", 22, entry("server.EXAMPLE.org"), entry("server.EXAMPLE.org"), false},
		{"changed", ip, 22, knownhosts.Line([]string{ip}, other), "", true},
		{"changed hashed", ip, 22, knownhosts.Line([]string{hash}, other), "", true},
		{"changed case", "Server.example.org", 22, knownhosts.Line([]string{"SERVER.EXAMPLE.ORG"}, other), "", true},
		{"authority", ip, 22, "@cert-authority " + knownhosts.Line([]string{ip}, other), "", true},
		{"revoked", ip, 22, "@revoked " + entry(ip), "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(path, []byte(tc.before), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{KnownHostsFiles: []string{path}, Port: tc.port}
			cfg.PinHostKey(key)
			for range 2 {
				err := cfg.SaveVerifiedHostKey(tc.host, key)
				if (err != nil) != tc.refuse {
					t.Fatalf("refuse=%v, got %v", tc.refuse, err)
				}
				if tc.refuse {
					var mismatch *knownhosts.KeyError
					var revoked *knownhosts.RevokedError
					if !errors.As(err, &revoked) && (!errors.As(err, &mismatch) || len(mismatch.Want) == 0) {
						t.Fatal(err)
					}
					tc.after = tc.before
				}
				got, err := os.ReadFile(path)
				if err != nil || string(got) != tc.after {
					t.Fatalf("got %q, %v, want %q", got, err, tc.after)
				}
			}
		})
	}
}

func TestReconnectWithSavedKey(t *testing.T) {
	s := startServer(t, nil)
	s.cfg.KnownHostsFiles = []string{filepath.Join(t.TempDir(), "ssh", "known_hosts")}
	if err := s.cfg.SaveVerifiedHostKey(s.cfg.Host, s.hostKey); err != nil {
		t.Fatal(err)
	}
	s.dial(t)
}
