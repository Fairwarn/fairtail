package config

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func profile(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fairtail.toml")
	if err := os.WriteFile(p, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	p := profile(t, ` # example
user = "ops" # comment
pubkey="~/key.pub"
tag="tag:web"
admin="group:#dev\"\\\t\n\u0041"
port = 2222
allow_public_tcp = [80, 443] # web
identity="~/key"
known_hosts="~/hosts"
auth_key_env="JOIN"
auth_key_file="~/secret"
`)
	got, err := Load(p)
	want := map[string]string{"user": "ops", "pubkey": filepath.Join(home, "key.pub"), "tag": "tag:web", "admin": "group:#dev\"\\\t\nA", "port": "2222", "allow_public_tcp": "80,443", "identity": filepath.Join(home, "key"), "known_hosts": filepath.Join(home, "hosts"), "auth_key_env": "JOIN", "auth_key_file": filepath.Join(home, "secret")}
	if err != nil || !maps.Equal(got, want) {
		t.Fatal(got, err)
	}
}

func TestInvalid(t *testing.T) {
	for line, msg := range map[string]string{
		"port=23": "duplicate", "ports=23": "unknown", `auth_key="private"`: "auth_key_env or auth_key_file",
		"allow_public_tcp=80": "array", "allow_public_tcp=[1,,2]": "integer", "allow_public_tcp=[1": "array",
		"allow_public_tcp=[1.2]": "integer", "user=ops": "string", `user="ops`: "string", `user="a"b`: "string", `user="\x41"`: "string",
		`pubkey=""`: "empty", `known_hosts=""`: "empty", "[host]": "expected",
	} {
		p := profile(t, "port=22\n"+line)
		_, err := Load(p)
		if err == nil || !strings.Contains(err.Error(), p+":2:") || !strings.Contains(err.Error(), msg) || strings.Contains(err.Error(), "private") {
			t.Error(line, err)
		}
	}
	for _, v := range []string{"022", "1.2", "0xff", "99999999999999999999999", ""} {
		if _, err := Load(profile(t, "port="+v)); err == nil {
			t.Error(v)
		}
	}
	if _, err := Load(profile(t, "#"+strings.Repeat("a", maxSize))); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatal(err)
	}
}

func TestMalformedKeyRedactsSecret(t *testing.T) {
	path := profile(t, "# profile\nauth_key: tskey-client-SECRET?ephemeral=false")
	_, err := Load(path)
	if err == nil || err.Error() != path+":2: expected key = value" {
		t.Fatalf("unexpected syntax error: %v", err)
	}
}
