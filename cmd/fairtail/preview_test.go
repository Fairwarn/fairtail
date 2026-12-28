package main

import (
	"bytes"
	"encoding/json"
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
	for _, s := range []string{"--- /etc/ssh/", "--- /etc/systemd/", "--- /etc/nftables.conf ---", "--- /etc/sysctl.d/", "--- /etc/apt/", "AllowUsers ops\n", "ListenAddress 100.64.0.10\n", "autogroup:admin"} {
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
	if !json.Valid([]byte(acl)) || !strings.Contains(acl, "group:ops") {
		t.Fatal(acl)
	}
	custom := invoke("plan", "--user", "ops", "--pubkey", publicKey, "--tag", "tag:web", "--admin", "group:ops", "--tailscale-ip", "100.64.0.42", "--allow-public-tcp", "443,80", "--allow-public-tcp", "80")
	if !strings.HasSuffix(custom, acl) || !strings.Contains(custom, "ListenAddress 100.64.0.42\n") || !strings.Contains(custom, "tcp dport { 80, 443 } accept") {
		t.Fatal(custom)
	}
}

func TestPreviewErrors(t *testing.T) {
	base := []string{"plan", "--user", "ops", "--pubkey", publicKey, "--tag", "tag:web"}
	for _, args := range [][]string{
		{"plan"}, {"acl", "snippet", "--tag", "tag:web"}, {"acl", "snippet", "--tag", "tag:web", "--admin", "ops\n"},
		{"acl", "snippet", "--tag", "tag:web", "--admin", "ops", "extra"},
		{"plan", "--user", "ops", "--tag", "tag:web", "--pubkey", "secret"},
		append(base, "--user", "root"), append(base, "--tag", "bad"), append(base, "--tailscale-ip", "::1"),
		append(base, "--allow-public-tcp", "22"), append(base, "--admin", ""), append(base, "--unknown"),
	} {
		var out, diagnostics bytes.Buffer
		if code := run(args, &out, &diagnostics); code != 2 || out.Len() != 0 || diagnostics.Len() == 0 || strings.Contains(diagnostics.String(), "secret") {
			t.Errorf("%q: exit %d stdout %q stderr %q", args, code, out.String(), diagnostics.String())
		}
	}
}
