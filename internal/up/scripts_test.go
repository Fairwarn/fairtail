package up

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/up/scripts"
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

func TestAccount(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const stubs = `
id() {
    test "$*" = "-u $EXISTING" || return 1
    echo 1000
}
useradd() { echo "useradd $*"; EXISTING=$4; }
usermod() { echo "usermod $*"; }
`
	t.Setenv("EXISTING", "ubuntu")
	for user, want := range map[string]string{
		"ubuntu": "usermod -aG sudo ubuntu",
		"ops":    "useradd --create-home --shell /bin/bash ops\nusermod -aG sudo ops",
	} {
		if got := shell(t, stubs+account, user); got != want {
			t.Errorf("setting up %s: got %q, want %q", user, got, want)
		}
	}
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
			replace := strings.NewReplacer("/sys/", "$ROOT/sys/", "/run/sshd", "$ROOT/run/sshd", "-o root -g root", "", "/etc/", "$ROOT/etc/", rollbackDir, "$ROOT/snapshot", "/usr/sbin/nft", "fake_nft", "systemctl", "fake_systemctl")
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
    case "$*" in
        "list tables")
            echo 'table ip6 nat'
            echo 'table inet fairtail-extra'
            if [ "$MODE" = socket ]; then echo 'table inet fairtail'; fi ;;
        "list table inet fairtail")
            test "$MODE" = socket || exit 1
            echo 'table inet fairtail { chain original {} }' ;;
        "-c -f rules.nft") cp "$3" "$ROOT/checked" ;;
        "-f rules.nft") cp "$2" "$ROOT/live" ;;
        *) echo "unexpected nft $*" >&2; exit 1 ;;
    esac
}
`
			files, _ := render.Lockdown(render.Config{User: "ops", IP: ip})
			files = append(files, render.File{Path: "/etc/nftables.d/00-fairtail-readme.nft", Content: "# managed\n"})
			local := root + "/etc/nftables.d/10-local.nft"
			const custom = "chain input { ip saddr 192.0.2.1 drop; }\n"
			put(t, local, custom)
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
			if info, err := os.Stat(root + "/run/sshd"); err != nil || !info.IsDir() {
				t.Fatal("missing SSH runtime directory", err)
			}
			for _, file := range files {
				if mode == "socket" {
					if readFile(t, root+file.Path) != "old" {
						t.Error(file.Path)
					}
				} else if _, err := os.Stat(root + file.Path); !os.IsNotExist(err) {
					t.Error(file.Path, err)
				}
			}
			if got := readFile(t, local); got != custom {
				t.Fatal(got)
			}
			rules := "table inet fairtail\ndelete table inet fairtail\n"
			if mode == "socket" {
				rules += "table inet fairtail { chain original {} }\n"
			}
			for _, file := range []string{"checked", "live"} {
				if got := readFile(t, root+"/"+file); got != rules {
					t.Error(file, got)
				}
			}
			log := readFile(t, root+"/log")
			for _, cmd := range []string{"daemon-reload", "enable ssh." + mode, "stop ssh.socket", "stop ssh.service", "start ssh." + mode, "disable nftables.service"} {
				if !strings.Contains(log, cmd) {
					t.Errorf("%s missing from %s", cmd, log)
				}
			}
		})
	}
}

func TestRollbackState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const stubs = `
systemctl() {
    case "$4" in
        fairtail-rollback.timer) echo "$TIMER" ;;
        fairtail-rollback.service) echo "$SERVICE" ;;
        *) exit 1 ;;
    esac
}
`
	for _, tc := range []struct {
		timer, service string
		dir            bool
		want           string
	}{
		{"inactive", "inactive", false, "clear"},
		{"inactive", "inactive", true, "stale"},
		{"inactive", "failed", false, "stale"},
		{"active", "inactive", true, "busy"},
		{"inactive", "active", true, "busy"},
	} {
		t.Setenv("TIMER", tc.timer)
		t.Setenv("SERVICE", tc.service)
		dir := t.TempDir()
		if !tc.dir {
			dir += "/absent"
		}
		t.Setenv("SNAPSHOT", dir)
		if got := shell(t, stubs+strings.ReplaceAll(rollbackState, rollbackDir, `"$SNAPSHOT"`)); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestAPTLockTimeout(t *testing.T) {
	for _, script := range []string{packages, tailscalePackage} {
		for line := range strings.SplitSeq(script, "\n") {
			if strings.Contains(line, "apt-get ") && !strings.Contains(line, "apt-get -o DPkg::Lock::Timeout=60 ") {
				t.Error(line)
			}
		}
	}
}

func TestAPTUpdateRetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	const stubs = `
now=0
date() { echo "$now"; }
sleep() { now=$((now + $1)); }
apt_get() {
    read -r n < "$COUNT"
    echo "$((n + 1))" > "$COUNT"
    if [ "$n" -lt "$FAILURES" ]; then
        echo "$MESSAGE" >&2
        return 100
    fi
}
`
	const locked = "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 123"
	for _, tc := range []struct {
		message, failures, attempts string
		status                      int
	}{
		{locked, "2", "3", 0},
		{locked, "99", "61", 100},
		{"E: Could not open lock file /var/lib/apt/lists/lock - Permission denied", "1", "1", 100},
	} {
		count := filepath.Join(t.TempDir(), "count")
		put(t, count, "0\n")
		t.Setenv("COUNT", count)
		t.Setenv("FAILURES", tc.failures)
		t.Setenv("MESSAGE", tc.message)
		cmd := exec.Command("sh", "-ec", stubs+strings.ReplaceAll(aptHelper, "apt-get", "apt_get")+"apt_update")
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.status || strings.TrimSpace(readFile(t, count)) != tc.attempts {
			t.Errorf("%+v: %v, output %s", tc, err, out)
		}
	}
}

func TestPrepareDropIns(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires GNU coreutils")
	}
	dir := filepath.Join(t.TempDir(), "nftables.d")
	script := strings.Replace(prepareDropIns, "-o root -g root", "", 1)
	shell(t, script, dir)
	local := filepath.Join(dir, "10-local.nft")
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0755 {
		t.Fatal(info, err)
	}
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	const rules = "chain input { ip saddr 192.0.2.1 drop; }\n"
	put(t, local, rules)
	shell(t, script, dir)
	if got := readFile(t, local); got != rules {
		t.Fatal(got)
	}
	readme := filepath.Join(dir, "00-fairtail-readme.nft")
	for line := range strings.Lines(readFile(t, readme)) {
		if !strings.HasPrefix(line, "#") {
			t.Fatal(line)
		}
	}
	for path, mode := range map[string]os.FileMode{dir: 0750, readme: 0644, local: 0600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatal(path, info, err)
		}
	}
}

func TestStandaloneSSH(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ROOT", root)
	put(t, root+"/sys/fs/cgroup/system.slice/ssh.service/cgroup.procs", "11\n12\n13\n14\n15\n")
	put(t, root+"/proc/11/cmdline", "/usr/sbin/sshd\x00-D\x00")
	put(t, root+"/proc/12/cmdline", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\x00")
	put(t, root+"/proc/13/cmdline", "sshd: ops@pts/0\x00")
	put(t, root+"/proc/14/cmdline", "sh\x00-c\x00/usr/sbin/sshd -D\x00")
	put(t, root+"/proc/15/cmdline", "/usr/sbin/sshd\x00-t\x00")
	put(t, root+"/proc/16/cmdline", "/usr/sbin/sshd\x00-D\x00")
	script := strings.NewReplacer("/sys/", "$ROOT/sys/", "/proc/", "$ROOT/proc/", "/run/sshd", "$ROOT/run/sshd", "kill -", "signal_pid -").Replace(scripts.StandaloneSSH)
	got := shell(t, `
systemctl() { echo "$*"; }
signal_pid() {
    echo "$*"
    if [ "$2" = 11 ]; then printf 'sshd: ops@pts/1' >"$ROOT/proc/11/cmdline"; fi
}
sleep() { echo "wait $1"; }
install() { echo "$*" | sed "s|$ROOT||"; }
`+script)
	const want = `disable --now ssh.socket
stop ssh.service
-TERM 11
-TERM 12
wait 1
wait 1
wait 1
-KILL 12
-d -m 0755 -o root -g root /run/sshd
enable ssh.service
start ssh.service
is-active --quiet ssh.service`
	if got != want {
		t.Fatalf("unexpected transition:\n%s", got)
	}
}
