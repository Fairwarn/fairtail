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
	if err := os.Symlink(target, filepath.Join(dir, "00-fairtail.conf")); err != nil {
		t.Fatal(err)
	}
	var diag bytes.Buffer
	if run([]string{"plan", "--config", target, "--out-dir", dir}, io.Discard, &diag) == 0 || !strings.Contains(diag.String(), "symlink") {
		t.Fatal(&diag)
	}
	after, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal(err)
	}
}
