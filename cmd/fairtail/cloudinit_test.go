package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/render"
)

func cloudData(t *testing.T, args ...string) string {
	t.Helper()
	var out, diag bytes.Buffer
	if run(append([]string{"cloud-init"}, args...), &out, &diag) != 0 {
		t.Fatal(diag.String())
	}
	return out.String()
}

const stagePath = "/run/fairtail-cloud-init"
const bootstrap = "/usr/local/sbin/fairtail-cloud-init.sh"

func cloudFiles(t *testing.T, data string) map[string]string {
	t.Helper()
	if !strings.HasPrefix(data, "#cloud-config\n") || !strings.Contains(data, "REPLACE_WITH_TAILSCALE_AUTH_KEY") {
		t.Fatal("missing header")
	}
	_, body, ok := strings.Cut(data, "\nwrite_files:\n")
	body, ok2 := strings.CutSuffix(body, "runcmd:\n  - ["+bootstrap+"]\n")
	if !ok || !ok2 {
		t.Fatal("missing cloud-init sections")
	}
	files := map[string]string{}
	for _, entry := range strings.Split(body, "  - path: ")[1:] {
		path, rest, _ := strings.Cut(entry, "\n")
		mode := "0644"
		if path == bootstrap {
			mode = "0700"
		}
		content, ok := strings.CutPrefix(rest, "    permissions: '"+mode+"'\n    defer: true\n    encoding: b64\n    content: ")
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(content))
		if !ok || err != nil || files[path] != "" {
			t.Fatalf("invalid write_files entry %s", path)
		}
		files[path] = string(raw)
	}
	if len(files) != 7 {
		t.Fatal("wrong file count")
	}
	return files
}

func TestCloudInit(t *testing.T) {
	t.Setenv("JOIN", "tskey-auth-secret")
	data := cloudData(t, "--config", hostProfile(t))
	files := cloudFiles(t, data)
	script := files[bootstrap]
	for _, want := range []string{"  - name: \"ops\"", "sudo: \"ALL=(ALL) NOPASSWD:ALL\"", "shell: /bin/bash", "ssh_authorized_keys:\n      - \"" + strings.TrimSuffix(publicKey, " preview") + "\""} {
		if !strings.Contains(data, want) {
			t.Errorf("missing %s", want)
		}
	}
	expected, err := render.Files(render.Config{User: "ops", IP: "$ip", Ports: []int{80, 443}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range expected {
		if strings.Contains(f.Path, "sshd_config.d") {
			if !strings.Contains(script, "Port 2222\n"+f.Content) {
				t.Fatal("wrong sshd template")
			}
		} else if files[stagePath+f.Path] != f.Content {
			t.Errorf("wrong content for %s", f.Path)
		}
	}
	if files[stagePath+"/etc/nftables.d/00-fairtail-readme.nft"] != render.NFTReadme || !strings.Contains(script, "--advertise-tags=tag:web") {
		t.Fatal("missing readme or tag")
	}
	for _, v := range files {
		if strings.Contains(v, "tskey-") {
			t.Fatal("key leaked")
		}
	}
	if strings.Contains(data, "tskey-") {
		t.Fatal("key leaked")
	}
}

func TestCloudOutput(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	if err := os.Mkdir(filepath.Join(dir, ".ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".ssh/id_ed25519.pub")
	if err := os.WriteFile(path, []byte(publicKey+" tskey-auth-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	expected := cloudData(t, "--user", "alice", "--allow-public-tcp", "443")
	if strings.Contains(expected, "tskey-") || strings.Contains(cloudFiles(t, expected)[bootstrap], "--advertise-tags") {
		t.Fatal("unexpected key comment or tag")
	}
	out := filepath.Join(dir, "data")
	if err := os.Link(path, out); err != nil {
		t.Fatal(err)
	}
	if cloudData(t, "--config", hostProfile(t), "--tag=", "--user", "alice", "--port", "22", "--allow-public-tcp", "443", "--out", out) != "" {
		t.Fatal("unexpected stdout")
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != expected {
		t.Fatal("profile override mismatch")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(out, link); err != nil {
		t.Fatal(err)
	}
	if run([]string{"cloud-init", "--pubkey", publicKey, "--out", link}, io.Discard, io.Discard) == 0 {
		t.Fatal("accepted symlink")
	}
	if cloudData(t, "--user", "alice", "--allow-public-tcp", "443") != expected {
		t.Fatal("overwrote linked key")
	}
}

func TestCloudInvalid(t *testing.T) {
	for _, args := range [][]string{{"--user", "root"}, {"--user", "tskey-auth-test"}, {"--user", "a\nb"}, {"--port", "0"}, {"--port", "65536"}, {"--pubkey", "bad"}, {"--tag", "tag:a;id"}, {"--auth-key-file", "key"}, {"--auth-key-env", "JOIN"}, {"--allow-public-tcp", "22"}, {"--port", "2222", "--allow-public-tcp", "2222"}} {
		var out bytes.Buffer
		if run(append([]string{"cloud-init", "--pubkey", publicKey}, args...), &out, io.Discard) == 0 || out.Len() != 0 {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestCloudBootstrap(t *testing.T) {
	files := cloudFiles(t, cloudData(t, "--pubkey", publicKey))
	script := files[bootstrap]
	for _, tc := range []struct{ key, ip, fail, last string }{
		{"REPLACE_WITH_TAILSCALE_AUTH_KEY", "", "", ""},
		{"", "", "rerun", ""},
		{"fake", "100.64.1.2", "missing", "enable --now tailscaled.service"},
		{"fake", "100.64.1.2", "system", "enable --now tailscaled.service"},
		{"fake", "100.64.1.2", "nologin", "enable --now tailscaled.service"},
		{"fake", "100.64.1.2", "nokey", "enable --now tailscaled.service"},
		{"fake", "100.64.1.2", "wrongkey", "enable --now tailscaled.service"},
		{"fake", "100.64.1.2", "enable", "restart ssh.service"},
		{"fake", "100.64.1.2", "join", "enable --now tailscaled.service"},
		{"fake", "100.128.1.2", "", "enable --now tailscaled.service"},
		{"fake", "100.64.1.256", "", "enable --now tailscaled.service"},
		{"fake", "100.64.1.2", "check", "-c -f /etc/nftables.conf"},
		{"fake", "100.64.1.2", "", "enable nftables.service"},
	} {
		dir := t.TempDir()
		put := func(path, content string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(dir+path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir+path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		for path, content := range files {
			put(path, content)
		}
		const ssh = "/etc/ssh/sshd_config.d/00-fairtail.conf"
		const wait = "/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf"
		for _, path := range []string{ssh, wait, "/etc/nftables.conf"} {
			put(path, "original")
		}
		if tc.key != "" {
			put("/run/fairtail.auth", tc.key)
		}
		if tc.fail == "wrongkey" {
			put("/home/.ssh/authorized_keys", "wrong")
		} else if tc.fail != "nokey" {
			put("/home/.ssh/authorized_keys", publicKey)
		}
		local := strings.NewReplacer("/sys/", dir+"/sys/", "-o root -g root", "", stagePath+"/etc/", dir+stagePath+"/etc/", "/etc/", dir+"/etc/", "/run/", dir+"/run/", bootstrap, dir+bootstrap).Replace(script)
		stubs := `
getent() {
    case "$FAIL" in
        missing) return 1 ;;
        system) uid=999 ;;
        *) uid=1000 ;;
    esac
    shell=/bin/bash
    if [ "$FAIL" = nologin ]; then shell=/usr/sbin/nologin; fi
    echo "ops:x:$uid:1000::$PWD/home:$shell"
}
stat() { echo 0:0:600; }
shred() { rm -f "$2"; }
sed() { echo bookworm; }
dpkg_query() { echo 'install ok installed'; }
systemctl() {
    if [ "$*" = "stop ssh.service" ]; then rmdir run/sshd; fi
    if [ "$*" = "start ssh.service" ]; then test -d run/sshd || return 1; fi
    echo "$*" >>trace; [ "$FAIL:$*" != "enable:enable nftables.service" ]; }
timeout() { shift; "$@"; }
tailscale() {
    if [ "$1" = up ]; then [ "$FAIL" != join ]; else echo "$IP"; fi
}
sleep() { :; }
sshd() { echo "$*" >>trace; }
sysctl() { echo "$*" >>trace; }
nft() { echo "$*" >>trace; [ "$FAIL" != check ]; }
`
		cmd := exec.Command("sh", "-c", stubs+strings.ReplaceAll(local, "dpkg-query", "dpkg_query"))
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "FAIL="+tc.fail, "IP="+tc.ip)
		output, err := cmd.CombinedOutput()
		trace, _ := os.ReadFile(dir + "/trace")
		if (err == nil) != (tc.last == "enable nftables.service" || tc.fail == "rerun") || !strings.HasSuffix(strings.TrimSpace(string(trace)), strings.ReplaceAll(tc.last, "/etc/", dir+"/etc/")) || (tc.last == "" && len(trace) > 0) {
			t.Fatalf("%+v: %v %s %s", tc, err, output, trace)
		}
		if tc.last == "enable nftables.service" && !strings.Contains(string(trace), "disable --now ssh.socket\nstop ssh.service\nenable ssh.service\nstart ssh.service\nis-active --quiet ssh.service") {
			t.Fatal(string(trace))
		}
		if tc.last != "enable nftables.service" {
			for _, path := range []string{ssh, wait, "/etc/nftables.conf"} {
				got, err := os.ReadFile(dir + path)
				if err != nil || string(got) != "original" {
					t.Fatalf("%+v changed %s", tc, path)
				}
			}
		} else if !strings.Contains(string(trace), "-p "+dir+"/etc/sysctl.d/99-fairtail.conf") {
			t.Fatal("wrong sysctl scope")
		}
		for _, path := range []string{bootstrap, "/run/fairtail.auth", stagePath} {
			if _, err := os.Stat(dir + path); !os.IsNotExist(err) {
				t.Fatal("cleanup failed")
			}
		}
	}
}
