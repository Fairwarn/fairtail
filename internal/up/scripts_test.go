package up

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/render"
)

func shell(t *testing.T, script string, args ...string) string {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"-ec", script, "sh"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func put(t *testing.T, file, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAuthorizedKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	file := filepath.Join(dir, ".ssh", "authorized_keys")
	put(t, file, "existing key without trailing newline")
	shell(t, authorizedKeys, publicKey)
	shell(t, authorizedKeys, publicKey)
	if got := readFile(t, file); got != "existing key without trailing newline\n"+publicKey+"\n" {
		t.Error(got)
	}
	for p, want := range map[string]os.FileMode{file: 0600, filepath.Dir(file): 0700} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Fatal(p, info, err)
		}
	}
	put(t, file, publicKey+" different comment\n")
	shell(t, authorizedKeys, publicKey)
	if got := readFile(t, file); got != publicKey+" different comment\n" {
		t.Error(got)
	}
}

// Redirect all paths into a temporary tree. No command contacts systemd
// or the kernel firewall, even when the tests run as root.
func TestRestoreScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux flock and GNU coreutils")
	}
	for _, mode := range []string{"service", "socket"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("ROOT", root)
			t.Setenv("MODE", mode)
			replace := strings.NewReplacer("/etc/", "$ROOT/etc/", rollbackDir, "$ROOT/snapshot", "/usr/sbin/nft", "fake_nft", "systemctl", "fake_systemctl")
			const stubs = `
fake_systemctl() {
    echo "$*" >>"$ROOT/log"
    if [ "$1" = show ]; then
        if [ "$3" = "ssh.$MODE" ]; then
            printf 'ActiveState=active\nUnitFileState=enabled\n'
        else
            printf 'ActiveState=inactive\nUnitFileState=disabled\n'
        fi
    fi
}
fake_nft() {
    if [ "$1" = list ] && [ "$MODE" = socket ]; then echo 'table inet original {}'; fi
    if [ "$1" = -f ]; then cp "$2" "$ROOT/live"; fi
}
`
			files, _ := render.Lockdown(render.Config{User: "ops", IP: ip})
			for _, file := range files {
				if mode == "socket" {
					put(t, root+file.Path, "old")
				}
			}
			if got := shell(t, stubs+replace.Replace(snapshot), "staging"); got != mode {
				t.Fatal(got)
			}
			put(t, root+"/snapshot/restore.sh", restore)
			for _, file := range files {
				stage := root + "/snapshot/new"
				put(t, stage, file.Content)
				shell(t, activate, stage, root+file.Path)
				if readFile(t, root+file.Path) != file.Content {
					t.Fatal(file.Path)
				}
			}
			shell(t, stubs+replace.Replace(restore))
			for _, file := range files {
				if mode == "socket" {
					if readFile(t, root+file.Path) != "old" {
						t.Error(file.Path)
					}
				} else if _, err := os.Stat(root + file.Path); !os.IsNotExist(err) {
					t.Error(file.Path, err)
				}
			}
			rules := "table inet fairtail\ndelete table inet fairtail\n"
			if mode == "socket" {
				rules = "flush ruleset\ntable inet original {}\n"
			}
			if got := readFile(t, root+"/live"); got != rules {
				t.Error(got)
			}
			log := readFile(t, root+"/log")
			for _, cmd := range []string{"daemon-reload", "enable ssh." + mode, "restart ssh." + mode, "disable nftables.service"} {
				if !strings.Contains(log, cmd) {
					t.Errorf("%s missing from %s", cmd, log)
				}
			}
		})
	}
}
