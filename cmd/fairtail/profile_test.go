package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/check"
	"github.com/Fairwarn/fairtail/internal/sshclient"
)

func hostProfile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fairtail.toml")
	data := `user="ops"
pubkey="` + publicKey + `"
port=2222
tag="tag:web"
admin="group:dev"
allow_public_tcp=[80,443]
identity="id"
known_hosts="hosts"
auth_key_env="JOIN"
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProfileCheck(t *testing.T) {
	for _, override := range []bool{false, true} {
		args := []string{"ops@100.64.0.1", "--config", hostProfile(t)}
		port, ports := 2222, []int{80, 443}
		if override {
			args = append(args, "--port", "22", "--allow-public-tcp", "8080")
			port, ports = 22, []int{8080}
		}
		var diag bytes.Buffer
		code := runCheck(args, io.Discard, &diag, func(cfg sshclient.Config, opts check.Options) (check.Report, error) {
			if cfg.Port != port || cfg.IdentityFile != "id" || !slices.Equal(cfg.KnownHostsFiles, []string{"hosts"}) || !slices.Equal(opts.AllowPublicTCP, ports) {
				t.Fatal(cfg, opts)
			}
			return check.Report{Passed: true}, nil
		})
		if code != 0 {
			t.Fatal(&diag)
		}
	}
}

func TestProfileUp(t *testing.T) {
	t.Setenv("JOIN", "test-key")
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "")
	for _, hosts := range []string{"hosts", "other"} {
		args := []string{"root@example.org", "--config", hostProfile(t), "--port", "22"}
		if hosts == "other" {
			args = append(args, "--initial-host-key-file", hosts)
		}
		var diag bytes.Buffer
		called := false
		runUpTerminal(args, io.Discard, &diag, func(_ context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
			called = true
			if cfg.Port != 22 || cfg.IdentityFile != "id" || cfg.TrustUnknownHost != nil || !slices.Equal(cfg.KnownHostsFiles, []string{hosts}) {
				t.Fatal(cfg)
			}
			return nil, errors.New("stop")
		}, false)
		if !called {
			t.Fatal(&diag)
		}
	}
}

func TestProfileExport(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "plan")
		args := []string{"plan", "--config", hostProfile(t), "--out-dir", dir}
		expected := map[string]string{"00-fairtail.conf": "AllowUsers ops", "wait-for-tailscale.conf": "tailscale", "nftables.conf": "443", "99-fairtail-resolved.conf": "LLMNR", "99-fairtail-sysctl.conf": "net.", "50unattended-upgrades-fairtail": "Unattended"}
		if tagged {
			expected["acl-snippet.hujson"] = "tag:web:2222"
		} else {
			args = append(args, "--tag=", "--user", "deploy", "--allow-public-tcp", "8080")
			expected["00-fairtail.conf"] = "AllowUsers deploy"
			expected["nftables.conf"] = "8080"
		}
		var out, diag bytes.Buffer
		if run(args, &out, &diag) != 0 {
			t.Fatal(&diag)
		}
		entries, err := os.ReadDir(dir)
		paths := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if err != nil || len(entries) != len(expected) || len(paths) != len(expected) {
			t.Fatal(entries, paths, err)
		}
		for name, part := range expected {
			p := filepath.Join(dir, name)
			data, err := os.ReadFile(p)
			if err != nil || !bytes.Contains(data, []byte(part)) || !slices.Contains(paths, p) {
				t.Fatal(p, string(data), err)
			}
			if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0644 {
				t.Fatal(info, err)
			}
		}
	}
}

func TestExportSymlink(t *testing.T) {
	dir := t.TempDir()
	target := hostProfile(t)
	before, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "acl-snippet.hujson")); err != nil {
		t.Fatal(err)
	}
	var diag bytes.Buffer
	if run([]string{"plan", "--config", target, "--out-dir", dir}, io.Discard, &diag) == 0 || !strings.Contains(diag.String(), "symlink") {
		t.Fatal(&diag)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected partial export: %v, %v", entries, err)
	}
	after, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal(err)
	}
}

func TestPlanProfileIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	key := filepath.Join(home, "custom.pub")
	if err := os.WriteFile(key, []byte(publicKey), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "fairtail.toml")
	if err := os.WriteFile(path, []byte(`user="ops"
identity="~/custom"`), 0600); err != nil {
		t.Fatal(err)
	}
	var diag bytes.Buffer
	if run([]string{"plan", "--config", path}, io.Discard, &diag) != 0 || !strings.Contains(diag.String(), key) {
		t.Fatal(&diag)
	}
}

func TestProfileAuthConflict(t *testing.T) {
	path := hostProfile(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("auth_key_file=\"missing\"\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"root@example.org", "--config", path}
	var diag bytes.Buffer
	called := false
	dial := func(_ context.Context, _ sshclient.Config) (sshclient.Runner, error) {
		called = true
		return nil, errors.New("stop")
	}
	if code := runUpTerminal(args, io.Discard, &diag, dial, false); called || code != 2 || !strings.Contains(diag.String(), "only one of auth_key_env and auth_key_file") {
		t.Fatal(code, &diag)
	}
	t.Setenv("OVERRIDE_KEY", "test-key")
	diag.Reset()
	runUpTerminal(append(args, "--auth-key-env", "OVERRIDE_KEY"), io.Discard, &diag, dial, false)
	if !called {
		t.Fatal(&diag)
	}
}
