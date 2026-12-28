package validate

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestInputs(t *testing.T) {
	for _, tc := range []struct {
		name      string
		check     func(string) error
		good, bad []string
	}{
		{"username", Username,
			[]string{"_", "ops_2-x", strings.Repeat("a", 32)},
			[]string{"root", "Root", "2ops", "-ops", strings.Repeat("a", 33)}},
		{"tag", Tag,
			[]string{"", "tag:0", "tag:a-b", "tag:" + strings.Repeat("a", 63)},
			[]string{"tag:", "ops", "tag:-a", "tag:Ops", "tag:a_b", "tag:" + strings.Repeat("a", 64)}},
		{"admin", Admin,
			[]string{"autogroup:admin", "group:ops-team", "ops+team@example.org"},
			[]string{"group:", "*", "a@b@c", "ops", "0.0.0.0", "autogroup:",
				"autogroup:member", "autogroup:danger-all", "autogroup:nope",
				"ops\tuser", "ops\\", "a\x00b", "a\u2028b"}},
		{"ip", TailscaleIP,
			[]string{"100.64.0.0", "100.127.255.255"},
			[]string{"100.63.255.255", "100.128.0.0", "100.64.0.1/32", "::ffff:100.64.0.1", "::1", "100.64.0.999"}},
	} {
		for _, s := range tc.good {
			if err := tc.check(s); err != nil {
				t.Errorf("%s rejected %q: %v", tc.name, s, err)
			}
		}
		if tc.name != "tag" {
			tc.bad = append(tc.bad, "")
		}
		for _, s := range append(tc.bad, "ops;id", "ops$(id)", "ops\n", "ops user", "ops'", "ops\"") {
			if tc.check(s) == nil {
				t.Errorf("%s accepted %q", tc.name, s)
			}
		}
	}
}

func TestPorts(t *testing.T) {
	got, err := Ports([]string{"65535,443,1", "80", "443,80"})
	if err != nil || !slices.Equal(got, []int{1, 80, 443, 65535}) {
		t.Fatalf("%v %v", got, err)
	}
	if ports, err := Ports(nil); len(ports) != 0 || err != nil {
		t.Fatal(ports, err)
	}
	for _, s := range []string{"", "0", "22", "80,022", "65536", "-1", "+1", "80,", ",80", "80,,443", "80;id", "80\n", " 80", "0x50"} {
		if _, err := Ports([]string{s}); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestPublicKey(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIARB/mCDAuXePSKznpNeGIqfSLr6C0xpEN5P/iTPXTID preview"
	path := filepath.Join(t.TempDir(), "public key")
	for _, s := range []string{key, key + "\n", key + "\r\n",
		"", "ssh-ed25519 broken", strings.Replace(key, "ed25519", "rsa", 1), "restrict " + key,
		"# comment\n" + key, key + "\n" + key, key + "\n\n", key + "\rcommand", key + "\r",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----",
	} {
		good := s == key || s == key+"\n" || s == key+"\r\n"
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		for _, arg := range []string{s, path} {
			if (PublicKey(arg) == nil) != good {
				t.Errorf("unexpected result for %q (input %q)", arg, s)
			}
		}
	}
}

func TestRejectCertificate(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"ops"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	if err := PublicKey(string(ssh.MarshalAuthorizedKey(cert))); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unexpected result: %v", err)
	}
}
