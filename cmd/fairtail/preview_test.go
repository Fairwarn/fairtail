package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIARB/mCDAuXePSKznpNeGIqfSLr6C0xpEN5P/iTPXTID preview"

func TestPreview(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	invoke := func(args ...string) string {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if code := run(args, &out, &diagnostics); code != 0 || diagnostics.Len() != 0 {
			t.Fatalf("exit %d: %s", code, &diagnostics)
		}
		return out.String()
	}
	path := filepath.Join(t.TempDir(), "key.pub")
	if err := os.WriteFile(path, []byte(publicKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	plan := invoke("plan", "--user", "ops", "--pubkey", path, "--tag", "tag:web")
	const resolved = "--- /etc/systemd/resolved.conf.d/99-fairtail.conf ---\n[Resolve]\nLLMNR=no\nMulticastDNS=no\n"
	for _, s := range []string{resolved, "--- /etc/ssh/", "--- /etc/systemd/", "--- /etc/nftables.conf ---", "--- /etc/sysctl.d/", "--- /etc/apt/", "AllowUsers ops\n", "ListenAddress 100.64.0.10\n", "group:ops", "preview placeholder"} {
		if !strings.Contains(plan, s) {
			t.Errorf("missing %q", s)
		}
	}
	for _, s := range []string{"tcp dport", "\033", publicKey, path} {
		if strings.Contains(plan, s) {
			t.Errorf("unexpected %q", s)
		}
	}
	acl := invoke("acl", "snippet", "--tag", "tag:web", "--admin", "group:ops")
	if !json.Valid([]byte(acl)) || !strings.Contains(acl, "group:ops") || !strings.Contains(acl, `"ip": ["tcp:22"]`) || !strings.Contains(acl, `"accept": ["tag:web:22"]`) {
		t.Fatal(acl)
	}
	customACL := invoke("acl", "snippet", "--tag", "tag:web", "--admin", "group:ops", "--port", "2222")
	for _, s := range []string{`"ip": ["tcp:2222"]`, `"accept": ["tag:web:2222"]`} {
		if !strings.Contains(customACL, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(customACL, `tcp:22"`) || strings.Contains(customACL, `tag:web:22"`) {
		t.Errorf("default port in %s", customACL)
	}
	custom := invoke("plan", "--user", "ops", "--pubkey", publicKey, "--tag", "tag:web", "--admin", "group:ops", "--tailscale-ip", "100.64.0.42", "--allow-public-tcp", "443,80", "--allow-public-tcp", "80", "--port", "2222")
	if strings.Contains(custom, "placeholder") || !strings.HasSuffix(plan, acl) || !strings.HasSuffix(custom, customACL) || !strings.Contains(custom, "ListenAddress 100.64.0.42\n") || !strings.Contains(custom, "tcp dport { 80, 443 } accept") {
		t.Fatal(custom)
	}
}

func TestPreviewErrors(t *testing.T) {
	base := []string{"plan", "--user", "ops", "--pubkey", publicKey, "--tag", "tag:web"}
	for _, args := range [][]string{
		{"plan"}, {"acl", "snippet", "--tag", "tag:web"}, {"acl", "snippet", "--tag", "tag:web", "--admin", "ops\n"},
		{"acl", "snippet", "--tag", "tag:web", "--admin", "ops", "extra"}, {"acl", "snippet", "--tag", "tag:web", "--port", "0"},
		{"plan", "--user", "ops", "--tag", "tag:web", "--pubkey", "secret"},
		append(base, "--user", "root"), append(base, "--tag", "bad"), append(base, "--tailscale-ip", "::1"),
		append(base, "--allow-public-tcp", "22"), append(base, "--admin", ""), append(base, "--unknown"),
		append(base, "--port", "0"), append(base, "--port", "65536"), append(base, "--port", "2222", "--allow-public-tcp", "2222"),
	} {
		var out, diagnostics bytes.Buffer
		if code := run(args, &out, &diagnostics); code != 2 || out.Len() != 0 || diagnostics.Len() == 0 || strings.Contains(diagnostics.String(), "secret") {
			t.Errorf("%q: exit %d stdout %q stderr %q", args, code, out.String(), diagnostics.String())
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPolicySourcesAndWrites(t *testing.T) {
	for _, cmd := range [][]string{
		{"plan", "--user", "ops", "--pubkey", publicKey},
		{"acl", "snippet"},
	} {
		base := append(cmd, "--tag", "tag:web", "--admin", "autogroup:admin")
		for _, extra := range [][]string{nil, {"--test-src", "autogroup:member"}, {"--test-src", "ops"}, {"--test-src", ""}} {
			var out, diag bytes.Buffer
			if code := run(append(base, extra...), &out, &diag); code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "--test-src") {
				t.Fatalf("exit %d: %s", code, &diag)
			}
		}
		for _, src := range []string{"group:ops", "ops@example.org"} {
			args := append(base, "--test-src", src)
			var out, diag bytes.Buffer
			if code := run(args, &out, &diag); code != 0 || strings.Count(out.String(), "autogroup:admin") != 2 || !strings.Contains(out.String(), `"src": "`+src+`"`) {
				t.Fatalf("exit %d: %s %s", code, &diag, &out)
			}
			if run(args, brokenWriter{}, &diag) == 0 {
				t.Fatal("write error ignored")
			}
		}
	}
}
