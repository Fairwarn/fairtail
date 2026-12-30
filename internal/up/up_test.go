package up

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Fairwarn/fairtail/internal/check"
	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/sshclient"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	publicKey    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIARB/mCDAuXePSKznpNeGIqfSLr6C0xpEN5P/iTPXTID"
	testSecret   = "tskey-test-private-value"
	ip           = "100.64.0.12"
	removeSecret = "rm -f -- " + secretPath
	join         = "tailscale up --auth-key=file:" + secretPath + " --advertise-tags=tag:web"
	probe        = "sh -c id && sudo -n true"
	arm          = "systemd-run --unit=fairtail-rollback"
	stop         = "systemctl stop fairtail-rollback.timer"
	firewall     = "/usr/sbin/nft list ruleset"
	checkNFT     = "/usr/sbin/nft -c -f /etc/nftables.conf"
	applyNFT     = "/usr/sbin/nft -f /etc/nftables.conf"
	testSSH      = "/usr/sbin/sshd -t"
	checkTimer   = "systemctl is-active --quiet fairtail-rollback.timer"
)

type machine struct {
	t            *testing.T
	opts         Options
	output       map[string]string
	dials        []sshclient.Config
	log          []string
	writes       map[string]string
	fail         string
	failCode     int
	loginUID     int
	drop, secret bool
	dialFailure  int
	retrySuccess bool
	hostKey      ssh.PublicKey
	drift        bool
	mode         string
	stage        string
}

type session struct {
	*machine
	number int
}

func newHost(t *testing.T) *machine {
	t.Helper()
	t.Setenv("FAIRTAIL_TS_AUTHKEY", testSecret)
	return &machine{t: t, mode: "service", failCode: 1, opts: Options{
		SSH:  sshclient.Config{Host: "example.org", User: "root", KnownHostsFiles: []string{filepath.Join(t.TempDir(), "public")}, IdentityFile: "id"},
		User: "ops", Tag: "tag:web", Admin: "group:ops", TestSource: "ops@example.org", Pubkey: publicKey + " comment",
		TailscaleKnownHosts: "tailnet", AllowPublicTCP: []string{"443,80", "443"},
	}, writes: map[string]string{}, output: map[string]string{
		"sudo -n -- id -u":        "0",
		"sh -ec " + rollbackState: "clear",
		"cat /etc/os-release":     "ID=debian\nVERSION_ID=13",
		"systemctl show --property=ActiveState --value firewalld.service": "inactive",
		"tailscale ip -4":                   ip + "\n",
		"ip -j address show dev tailscale0": `[{"ifname":"tailscale0","addr_info":[{"local":"100.64.0.12"}]}]`,
		"ss -H -tulnp":                      "tcp LISTEN 0 128 100.64.0.12:22 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*",
		"systemctl show --property=LoadState,ActiveState,UnitFileState ssh.socket":  "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled",
		"systemctl show --property=LoadState,ActiveState,UnitFileState ssh.service": "LoadState=loaded\nActiveState=active\nUnitFileState=enabled",
		"systemctl is-enabled nftables.service":                                     "enabled",
		"systemctl is-enabled apt-daily.timer":                                      "enabled",
		"systemctl is-enabled apt-daily-upgrade.timer":                              "enabled",
		"systemctl show --property=ActiveState --value apt-daily.timer":             "active",
		"systemctl show --property=ActiveState --value apt-daily-upgrade.timer":     "active",
		"dpkg-query -W -f=${Status} unattended-upgrades":                            "install ok installed",
	}}
}

func (m *machine) dial(ctx context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
	if ctx.Err() != nil {
		m.t.Fatal(ctx.Err())
	}
	m.dials = append(m.dials, cfg)
	n := len(m.dials)
	m.log = append(m.log, fmt.Sprintf("dial %d %s@%s", n, cfg.User, cfg.Host))
	if m.dialFailure > 0 && n >= m.dialFailure && (n == m.dialFailure || !m.retrySuccess) {
		return nil, errors.New(testSecret)
	}
	return &session{m, n}, nil
}

func (s *session) HostKey() ssh.PublicKey { return s.hostKey }

func (s *session) Close() error {
	s.log = append(s.log, fmt.Sprintf("close %d", s.number))
	return nil
}

func (s *session) WriteFile(_ context.Context, p string, data []byte, mode os.FileMode, sudo bool) error {
	if sudo != (s.loginUID != 0) || s.number != 1 || strings.Contains(string(data), testSecret) {
		s.t.Fatal("unsafe write", p)
	}
	if p == rollbackDir+"/restore.sh" && (mode != 0700 || string(data) != restore) {
		s.t.Fatal("bad restore script")
	}
	if s.stage != "" {
		p = strings.Replace(p, s.stage+"/", rollbackDir+"/", 1)
	}
	s.writes[p] = string(data)
	s.log = append(s.log, "write "+p)
	if s.fail == p {
		return errors.New(testSecret)
	}
	return nil
}

func (s *session) WriteSecretFile(_ context.Context, p string, data []byte, mode os.FileMode, sudo bool) error {
	if p != secretPath || mode != 0600 || string(data) != testSecret || sudo != (s.loginUID != 0) || s.number != 1 {
		s.t.Fatal("unsafe secret write")
	}
	s.log = append(s.log, "secret "+p)
	s.secret = true
	if s.fail == p {
		return errors.New(testSecret)
	}
	return nil
}

func (s *session) Run(ctx context.Context, argv ...string) (sshclient.Result, error) {
	raw := strings.Join(argv, " ")
	s.log = append(s.log, fmt.Sprintf("%d %s", s.number, raw))
	if strings.Contains(raw, testSecret) {
		s.t.Fatal("secret in argv")
	}
	cmd := strings.TrimPrefix(raw, "sudo -n -- ")
	if s.drop && s.number == 1 && cmd == removeSecret || s.fail != "" && s.fail != secretPath && strings.Contains(raw, s.fail) {
		status := s.failCode
		if s.drop {
			status = -1
		}
		return sshclient.Result{Stdout: testSecret, Stderr: testSecret, ExitCode: status}, errors.New(testSecret)
	}
	out := s.output[cmd]
	switch {
	case raw == "sudo -n -- id -u":
		out = s.output[raw]
	case cmd == "id -u":
		out = fmt.Sprint(s.loginUID)
		if s.number >= 3 {
			out = "1000"
		}
	case strings.HasPrefix(cmd, arm):
		if !slices.Equal(argv[len(argv)-2:], []string{"/bin/sh", rollbackDir + "/restore.sh"}) {
			s.t.Fatal("expected explicit shell for rollback", argv)
		}
	case cmd == "systemctl --failed --no-legend --plain" && s.number >= 3 && s.drift:
		out = "broken.service"
	case slices.Contains(argv, packages) || slices.Contains(argv, tailscalePackage):
		deadline, ok := ctx.Deadline()
		if left := time.Until(deadline); !ok || left > 5*time.Minute || left < 4*time.Minute {
			s.t.Fatal("wrong package timeout", left)
		}
	case strings.Contains(cmd, snapshot):
		out = s.mode
		s.stage = argv[len(argv)-1]
	case strings.Contains(cmd, guarded):
		if !slices.Contains(argv, s.stage) || s.stage == "" {
			s.t.Fatal("missing rollback guard")
		}
	case cmd == removeSecret:
		if ctx.Err() != nil {
			s.t.Fatal("cleanup canceled")
		}
		s.secret = false
	case strings.Contains(cmd, "echo present"):
		out = "absent"
		if _, ok := s.output["cat "+argv[len(argv)-1]]; ok {
			out = "present"
		}
	case strings.HasPrefix(cmd, "/usr/sbin/sshd -T"):
		out = "listenaddress 100.64.0.12:22\npermitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\nauthenticationmethods publickey"
	case cmd == firewall && s.number >= 3:
		out = s.writes[rollbackDir+"/new-nftables.conf"]
	case cmd == "cat /etc/systemd/system/ssh.service.d/wait-for-tailscale.conf":
		out = s.writes[rollbackDir+"/new-wait-for-tailscale.conf"]
	case cmd == "apt-config dump":
		out = s.writes["/etc/apt/apt.conf.d/50unattended-upgrades-fairtail"]
	}
	return sshclient.Result{Stdout: out}, nil
}

func (m *machine) run(wantErr string) string {
	m.t.Helper()
	var out bytes.Buffer
	err := Run(m.t.Context(), m.opts, m.dial, &out)
	log := strings.Join(m.log, "\n")
	if strings.Contains(out.String()+log+fmt.Sprint(err), testSecret) {
		m.t.Fatal("secret leaked")
	}
	if (err == nil) != (wantErr == "") || err != nil && !strings.Contains(err.Error(), wantErr) {
		m.t.Fatalf("want %q, got %v\n%s", wantErr, err, &out)
	}
	if m.secret {
		m.t.Fatal("temporary secret left behind")
	}
	return out.String()
}

func (m *machine) sequence(steps ...string) {
	m.t.Helper()
	remaining := m.log
	for _, step := range steps {
		i := slices.IndexFunc(remaining, func(s string) bool { return strings.Contains(s, step) })
		if i < 0 {
			m.t.Fatalf("missing or out of order: %q", step)
		}
		remaining = remaining[i+1:]
	}
}

func (m *machine) forbid(actions ...string) {
	m.t.Helper()
	for _, a := range actions {
		if strings.Contains(strings.Join(m.log, "\n"), a) {
			m.t.Errorf("unexpected %s", a)
		}
	}
}

func TestBootstrap(t *testing.T) {
	for _, mode := range []string{"service", "socket"} {
		t.Run(mode, func(t *testing.T) {
			m := newHost(t)
			m.mode = mode
			if mode == "socket" {
				m.opts.SSH.User = "ubuntu"
				m.loginUID = 1000
				m.output["cat /etc/os-release"] = "ID=ubuntu\nVERSION_ID=24.04"
			}
			out := m.run("")
			if len(m.dials) != 3 {
				t.Fatal(m.dials)
			}
			for _, cfg := range m.dials[1:] {
				if cfg.PreferredPublicKey == nil || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cfg.PreferredPublicKey))) != publicKey {
					t.Fatal("missing preferred login key")
				}
				if cfg.Host != ip || cfg.User != "ops" || cfg.IdentityFile != "id" || cfg.HostKeyCallback != nil || !slices.Equal(cfg.KnownHostsFiles, []string{"tailnet"}) {
					t.Fatal(cfg)
				}
			}
			m.sequence(firewall, packages, firewall, account, authorizedKeys, "visudo -cf", "sysctl -p",
				"enable --now apt-daily.timer apt-daily-upgrade.timer", tailscalePackage, "enable --now tailscaled.service",
				"secret "+secretPath, join, removeSecret, "tailscale ip -4", "dial 2 ops@"+ip, "2 "+probe, "close 2",
				snapshot, "write "+rollbackDir+"/restore.sh", arm+" --on-active=75s", checkTimer,
				"new-00-fairtail.conf", testSSH, "new-wait-for-tailscale.conf", "systemctl daemon-reload",
				prepareDropIns+" sh /etc/nftables.d", "new-nftables.conf", checkNFT, applyNFT, "enable nftables.service")
			if !strings.Contains(m.writes[rollbackDir+"/new-nftables.conf"], `include "/etc/nftables.d/*.nft"`) {
				t.Fatal("missing nftables drop-in include")
			}
			if mode == "socket" {
				m.sequence("1 id -u", "1 sudo -n -- true", "sudo -n -- id -u", "sh ubuntu noble", applyNFT, "sh -ec systemctl disable --now ssh.socket\nsystemctl stop ssh.service", "dial 3")
			} else {
				m.forbid("disable --now ssh.socket", "1 sudo ")
				m.sequence("sh debian trixie", applyNFT, "enable ssh.service", "reload-or-restart ssh.service", "dial 3")
			}
			m.sequence("dial 3 ops@"+ip, "3 sudo -n -- ss -H", "3 sudo -n -- /usr/sbin/sshd -T", "3 cat /etc/systemd", "3 sudo -n -- "+firewall, "3 systemctl --failed", "3 sudo -n -- flock", "close 3", "close 1")
			m.sequence(stop)
			if !strings.Contains(stopTimer, "reset-failed fairtail-rollback.service fairtail-rollback.timer") || !strings.Contains(stopTimer, "rm -rf -- "+rollbackDir) {
				t.Fatal(stopTimer)
			}
			lines := strings.Split(out, "\n")
			for i := range 7 {
				if !strings.HasPrefix(lines[i], fmt.Sprintf("✓ [%d/7] ", i+1)) || !strings.HasSuffix(lines[i], ")") {
					t.Fatal(out)
				}
			}
			acl, _ := render.ACL(m.opts.Tag, m.opts.Admin, m.opts.TestSource, 22)
			if !strings.Contains(out, "ssh -i id ops@"+ip+"\n") || !strings.HasSuffix(out, acl) {
				t.Fatal(out)
			}
			files, _ := render.Files(render.Config{User: "ops", IP: ip, Ports: []int{80, 443}})
			for _, file := range files {
				if m.writes[file.Path] != file.Content && m.writes[rollbackDir+"/new-"+filepath.Base(file.Path)] != file.Content {
					t.Error(file.Path)
				}
			}
		})
	}
}

func TestBootstrapUIDZero(t *testing.T) {
	m := newHost(t)
	m.opts.SSH.User = "admin"
	m.run("")
	m.sequence("1 id -u", "1 cat /etc/os-release", packages, join, "2 "+probe, stop)
	m.forbid("1 sudo ")
}

func TestSudoPreflightFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{
		{"missing sudo", 127},
		{"password required", 1},
		{"sudo runs as non-root", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newHost(t)
			m.opts.SSH.User, m.loginUID = "debian", 1000
			want := []string{"dial 1 debian@example.org", "1 id -u", "1 sudo -n -- true"}
			if tc.code != 0 {
				m.fail, m.failCode = "sudo -n -- true", tc.code
			} else {
				m.output["sudo -n -- id -u"] = "1001"
				want = append(want, "1 sudo -n -- id -u")
			}
			m.run("root@example.org or install sudo and grant passwordless sudo to debian")
			if !slices.Equal(m.log, append(want, "close 1")) {
				t.Fatalf("unexpected preflight actions: %q", m.log)
			}
		})
	}
}

func TestSudoBootstrap(t *testing.T) {
	for _, user := range []string{"ops", "ubuntu"} {
		t.Run(user, func(t *testing.T) {
			m := newHost(t)
			m.opts.SSH.User, m.loginUID = "ubuntu", 1000
			m.opts.User = user
			m.opts.AuthKeyFile = filepath.Join(t.TempDir(), "key")
			put(t, m.opts.AuthKeyFile, testSecret+"\n")
			t.Setenv("FAIRTAIL_TS_AUTHKEY", "")
			m.run("")
			for _, action := range m.log {
				if strings.HasPrefix(action, "1 ") && action != "1 id -u" && !strings.HasPrefix(action, "1 sudo -n -- ") {
					t.Fatalf("unelevated bootstrap command: %q", action)
				}
			}
			m.sequence("1 id -u", "1 sudo -n -- true", "1 sudo -n -- id -u",
				account+" sh "+user, "runuser -u "+user+" -- sh -ec "+authorizedKeys+" sh "+publicKey,
				"secret "+secretPath, join, removeSecret, "dial 2 "+user+"@"+ip, "2 "+probe, "close 2",
				snapshot, "write "+rollbackDir+"/restore.sh", arm, checkTimer, testSSH, checkNFT, applyNFT,
				"dial 3 "+user+"@"+ip, "3 sudo -n -- "+firewall, "3 systemctl --failed", "3 sudo -n -- flock", "close 3", "close 1")
			m.sequence("3 systemctl --failed", stop)
			if m.writes["/etc/sudoers.d/fairtail-"+user+".tmp"] != user+" ALL=(ALL:ALL) NOPASSWD: ALL\n" {
				t.Fatal("incorrect sudoers rule")
			}
			config := m.writes[rollbackDir+"/new-00-fairtail.conf"]
			for _, line := range []string{"AllowUsers " + user, "PermitRootLogin no", "ListenAddress " + ip} {
				if !strings.Contains(config, line+"\n") {
					t.Errorf("missing %q in SSH configuration", line)
				}
			}
		})
	}
}

func TestSudoCleanupAfterInterruptedWrite(t *testing.T) {
	m := newHost(t)
	m.opts.SSH.User, m.loginUID = "admin", 1000
	m.fail, m.drop = secretPath, true
	m.run("temporary Tailscale key")
	m.sequence("1 sudo -n -- systemd-run --unit=fairtail-auth-cleanup", "secret "+secretPath,
		"dial 2 admin@example.org", "2 sudo -n -- "+removeSecret, "2 sudo -n -- systemctl stop fairtail-auth-cleanup.timer")
	m.forbid(join, arm)
}

func TestSudoBootstrapFailedProofs(t *testing.T) {
	m := newHost(t)
	m.opts.SSH.User, m.loginUID, m.opts.User = "ubuntu", 1000, "ubuntu"
	m.fail = probe
	m.run("Public SSH and firewall were not changed.")
	m.sequence("dial 2 ubuntu@"+ip, "2 "+probe, "close 2", "close 1")
	m.forbid(snapshot, arm, testSSH, applyNFT)

	m = newHost(t)
	m.opts.SSH.User, m.loginUID, m.opts.User = "ubuntu", 1000, "ubuntu"
	m.drift = true
	m.run("rollback timer will restore access")
	m.sequence("2 "+probe, arm, checkTimer, applyNFT, "dial 3 ubuntu@"+ip, "3 systemctl --failed", "close 3", "close 1")
	m.forbid(stop, "reset-failed", "rm -rf -- "+rollbackDir)
}

func TestFreshHostNFT(t *testing.T) {
	const probeNFT = "sh -c test -x /usr/sbin/nft || echo missing"
	for _, tc := range []struct{ name, rules, want string }{
		{"installed", "", ""},
		{"unsupported kernel", "", "nf_tables"},
		{"conflicting table", "table inet ufw { }", "UFW"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newHost(t)
			m.output[probeNFT] = "missing\n"
			m.output[firewall] = tc.rules
			if tc.want == "nf_tables" {
				m.fail = firewall
			}
			m.run(tc.want)
			m.sequence(probeNFT, packages, firewall)
			if tc.want != "" {
				m.forbid(account, "write ", "secret ", tailscalePackage, join, arm, applyNFT)
			} else {
				m.sequence(packages, firewall, account, join, arm, applyNFT)
			}
		})
	}
}

func TestPreflight(t *testing.T) {
	for _, tc := range []struct{ cmd, out, want string }{
		{"systemctl --failed --no-legend --plain", "broken.service", "failed systemd units"},
		{"sh -ec " + rollbackState, "stale", "reset-failed fairtail-rollback.service"},
		{"sh -ec " + rollbackState, "busy", "wait for any active rollback"},
		{"cat /etc/os-release", "ID=debian\nVERSION_ID=11", "unsupported OS"},
		{firewall, "table ip filter { chain ufw-user-input { } }", "UFW"},
		{"cat /etc/ufw/ufw.conf", "ENABLED=yes", "UFW"},
		{"systemctl show --property=ActiveState --value firewalld.service", "active", "firewalld"},
		{"cat /etc/ssh/sshd_config", "Match User ops", "Match"},
		{"cat /etc/default/ssh", "SSHD_OPTS=-p2222", "SSHD_OPTS"},
		{firewall, "", "nf_tables"}, {"test -d /run/systemd/system", "", "systemd"}, {"id -u", "", "sudo"},
	} {
		m := newHost(t)
		if tc.out == "" {
			m.fail = tc.cmd
		} else {
			m.output[tc.cmd] = tc.out
		}
		m.run(tc.want)
		m.forbid(packages, "write ", "secret ")
	}
}

func TestSecretCleanup(t *testing.T) {
	for _, tc := range []struct {
		fail, want string
		drop       bool
	}{
		{join, "tailscale up failed", false}, {join, "tailscale up failed", true}, {secretPath, "temporary Tailscale key", true},
	} {
		m := newHost(t)
		m.fail, m.drop = tc.fail, tc.drop
		m.run(tc.want)
		m.sequence("systemd-run --unit=fairtail-auth-cleanup", "secret "+secretPath, removeSecret, "systemctl stop fairtail-auth-cleanup.timer")
		if tc.drop {
			m.sequence("dial 2 root@example.org", "2 "+removeSecret)
		}
		m.forbid("tailscale ip -4", arm)
	}
	m := newHost(t)
	m.output["tailscale ip -4"] = "192.0.2.1"
	m.run("IPv4")
	m.sequence(join, removeSecret, "tailscale ip -4")
	m.forbid("dial 2")
}

func TestAbortBeforeArm(t *testing.T) {
	for _, failure := range []string{probe, "connection"} {
		m := newHost(t)
		if failure == probe {
			m.fail = probe
		} else {
			m.dialFailure = 2
		}
		m.run("Public SSH and firewall were not changed.")
		m.forbid(arm, snapshot, "write "+rollbackDir, "00-fairtail.conf", "nftables.conf")
	}
	m := newHost(t)
	m.fail = checkTimer
	m.run("cannot confirm")
	m.forbid("new-00-fairtail.conf", applyNFT, stop)
}

func TestArmedFailures(t *testing.T) {
	for _, failure := range []string{testSSH, checkNFT, applyNFT, "connection", "ss -H", "drift", rollbackDir + "/new-nftables.conf"} {
		t.Run(failure, func(t *testing.T) {
			check := func(t *testing.T) {
				m := newHost(t)
				m.opts.Rollback = 20 * time.Second
				switch failure {
				case "connection":
					m.dialFailure = 3
				case "drift":
					m.drift = true
				default:
					m.fail = failure
					m.drop = failure == "ss -H"
				}
				m.run("rollback timer will restore access")
				m.sequence(arm+" --on-active=20s", checkTimer)
				m.forbid(stop, "reset-failed", "rm -rf -- "+rollbackDir)
				if failure == checkNFT || failure == testSSH {
					m.forbid(applyNFT, "reload-or-restart ssh.service", "restart ssh.service", "dial 3")
				}
				if failure == "connection" && len(m.dials) != 22 {
					t.Fatalf("expected twenty retries, got %d", len(m.dials)-2)
				}
			}
			// A refused connection is retried for five seconds.
			if failure == "connection" {
				synctest.Test(t, check)
				return
			}
			check(t)
		})
	}
}

func TestInvalidInputs(t *testing.T) {
	for _, bad := range []func(*Options){
		func(o *Options) { o.User = "root" }, func(o *Options) { o.Tag = "web" }, func(o *Options) { o.Pubkey = "bad" },
		func(o *Options) { o.Admin = "*" }, func(o *Options) { o.TestSource = "*" }, func(o *Options) { o.AllowPublicTCP = []string{"22"} },
		func(o *Options) { o.Rollback = 14 * time.Second }, func(o *Options) { t.Setenv("FAIRTAIL_TS_AUTHKEY", "  \n") },
	} {
		m := newHost(t)
		bad(&m.opts)
		m.run("cannot start bootstrap")
		if len(m.dials) != 0 {
			t.Fatal("dialed before validation")
		}
	}
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPinnedHostAndReloadRetry(t *testing.T) {
	m := newHost(t)
	m.opts.SSH.IdentityFile, m.opts.Pubkey = testProofIdentity(t)
	m.opts.TailscaleKnownHosts = ""
	m.opts.SSH.TrustUnknownHost = func(string, net.Addr, ssh.PublicKey) (bool, error) { return true, nil }
	m.opts.SSH.PromptPassword = func(string) (string, error) { return "", nil }
	m.hostKey = newKey(t)
	m.dialFailure = 3
	m.retrySuccess = true
	m.run("")
	m.sequence("dial 2 ops@"+ip, "2 "+probe, "dial 3 ops@"+ip, "dial 4 ops@"+ip, "4 systemctl --failed", stop)
	other := newKey(t)
	for _, cfg := range m.dials[1:] {
		if cfg.TrustUnknownHost != nil || cfg.PromptPassword != nil {
			t.Fatal("interactive proof")
		}
		if cfg.HostKeyCallback == nil || !slices.Equal(cfg.HostKeyAlgorithms, []string{ssh.KeyAlgoED25519}) {
			t.Fatal("missing pin")
		}
		if err := cfg.HostKeyCallback(ip+":22", &net.TCPAddr{}, m.hostKey); err != nil {
			t.Fatal(err)
		}
		if cfg.HostKeyCallback(ip+":22", &net.TCPAddr{}, other) == nil {
			t.Fatal("accepted a different host key")
		}
	}
}

func TestCheckAfterBootstrap(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, ".ssh", "known_hosts")
	key := newKey(t)
	for range 2 {
		m := newHost(t)
		m.opts.SSH.KnownHostsFiles = nil
		m.opts.TailscaleKnownHosts = ""
		m.hostKey = key
		m.run("")
		got, err := os.ReadFile(path)
		if err != nil || string(got) != knownhosts.Line([]string{ip}, key)+"\n" {
			t.Fatalf("got %q, %v", got, err)
		}
		for name, mode := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
			if info, err := os.Stat(name); err != nil || info.Mode().Perm() != mode {
				t.Fatalf("wrong permissions on %s", name)
			}
		}

		// A fresh check has only known_hosts, with no pin or trust prompt.
		verify, err := knownhosts.New(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := verify(ip+":22", &net.TCPAddr{}, key); err != nil {
			t.Fatal(err)
		}
		report, err := check.Run(t.Context(), &session{m, 4}, ip, check.Options{LoginUser: "ops", AllowPublicTCP: []int{80, 443}})
		if err != nil || !report.Passed {
			t.Fatalf("check ops@%s: %+v, %v", ip, report, err)
		}
	}
}

func TestSaveTailscaleKeyAfterVerification(t *testing.T) {
	for _, tc := range []struct{ fail, want string }{
		{probe, "SSH proof failed"},
		{testSSH, "rollback timer"},
		{"ss -H", "rollback timer"},
		{stop, "disarm was not confirmed"},
		{"", ""},
	} {
		m := newHost(t)
		m.opts.TailscaleKnownHosts = ""
		m.hostKey = newKey(t)
		m.opts.SSH.Port = 2222
		m.fail = tc.fail
		m.run(tc.want)
		got, err := os.ReadFile(m.opts.SSH.KnownHostsFiles[0])
		if tc.fail != "" {
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("wrote known_hosts on failure at %q: %q, %v", tc.fail, got, err)
			}
		} else if err != nil || string(got) != knownhosts.Line([]string{"[" + ip + "]:2222"}, m.hostKey)+"\n" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
}

func TestWarnOnTailscaleKeyConflict(t *testing.T) {
	m := newHost(t)
	m.opts.TailscaleKnownHosts = ""
	m.hostKey = newKey(t)
	path := m.opts.SSH.KnownHostsFiles[0]
	before := knownhosts.Line([]string{ip}, newKey(t))
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	out := m.run("")
	m.sequence(stop)
	if !strings.Contains(out, "host key changed for "+ip) || !strings.Contains(out, path+":1") {
		t.Fatal(out)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != before {
		t.Fatalf("changed known_hosts: %q, %v", got, err)
	}
}

func TestNoVerifiedKey(t *testing.T) {
	m := newHost(t)
	m.opts.TailscaleKnownHosts = ""
	m.run("verified host key")
	m.forbid(packages, "write ", "secret ")
}

func TestCustomSSHPort(t *testing.T) {
	m := newHost(t)
	m.opts.SSH.Port = 2222
	out := m.run("")
	for _, want := range []string{"ssh -p 2222 -i id ops@", `"tcp:2222"`, `"tag:web:2222"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}

func TestReconnectRetryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start, attempts := time.Now(), 0
		b := bootstrap{dial: func(context.Context, sshclient.Config) (sshclient.Runner, error) {
			attempts++
			if time.Since(start) >= 5*time.Second {
				t.Fatal("retried after deadline")
			}
			return nil, syscall.ECONNREFUSED
		}}
		_, err := b.reconnect(t.Context())
		if !errors.Is(err, syscall.ECONNREFUSED) || attempts != 20 || time.Since(start) < 4750*time.Millisecond {
			t.Fatalf("reconnect stopped after %s and %d attempts with %v", time.Since(start), attempts, err)
		}
	})
}

func TestReconnectSlowHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		b := bootstrap{dial: func(ctx context.Context, _ sshclient.Config) (sshclient.Runner, error) {
			attempts++
			if attempts == 1 {
				return nil, syscall.ECONNREFUSED
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(6 * time.Second):
				return &session{}, nil
			}
		}}
		if _, err := b.reconnect(t.Context()); err != nil || attempts != 2 {
			t.Fatalf("got %d attempts, err %v", attempts, err)
		}
	})
}

func TestResolved(t *testing.T) {
	const (
		state   = "systemctl show --property=ActiveState --value systemd-resolved.service"
		restart = "systemctl restart systemd-resolved.service"
		dir     = "/etc/systemd/resolved.conf.d"
		file    = dir + "/99-fairtail.conf"
	)
	// systemctl show reports inactive for both stopped and missing units.
	for _, status := range []string{"active", "inactive"} {
		t.Run(status, func(t *testing.T) {
			m := newHost(t)
			m.output[state] = status + "\n"
			m.run("")
			m.sequence(packages, "mkdir -p "+dir, "write "+file, state, join)
			if m.writes[file] != "[Resolve]\nLLMNR=no\nMulticastDNS=no\n" {
				t.Fatal(m.writes[file])
			}
			if status == "active" {
				m.sequence(state, restart, join)
			} else {
				m.forbid(restart)
			}
		})
	}
	t.Run("restart failure", func(t *testing.T) {
		m := newHost(t)
		m.output[state] = "active"
		m.fail = restart
		m.run("restart systemd-resolved.service")
		m.forbid(join, arm)
	})
}

func TestPasswordBootstrapRequiresProofSource(t *testing.T) {
	for _, sock := range []string{"", t.TempDir() + "/missing"} {
		t.Setenv("SSH_AUTH_SOCK", sock)
		m := newHost(t)
		m.opts.SSH.IdentityFile = ""
		m.opts.SSH.PromptPassword = func(string) (string, error) { return "", nil }
		m.run("SSH proofs require")
		if len(m.dials) != 0 {
			t.Fatal("connected without proof credentials")
		}
	}
}

func testProofIdentity(t *testing.T) (string, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return path, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
}

func TestProofKeySources(t *testing.T) {
	for _, name := range []string{"empty agent", "wrong identity", "matching agent", "sibling fallback"} {
		t.Run(name, func(t *testing.T) {
			m := newHost(t)
			m.opts.SSH.PromptPassword = func(string) (string, error) { return "", nil }
			t.Setenv("SSH_AUTH_SOCK", "")
			if name != "wrong identity" {
				m.opts.SSH.IdentityFile = ""
				socket := filepath.Join(t.TempDir(), "agent")
				listener, err := net.Listen("unix", socket)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				t.Setenv("SSH_AUTH_SOCK", socket)
				ring := agent.NewKeyring()
				if name == "sibling fallback" {
					m.opts.ProofIdentity, m.opts.Pubkey = testProofIdentity(t)
				}
				if name == "matching agent" {
					pub, key, err := ed25519.GenerateKey(nil)
					if err != nil {
						t.Fatal(err)
					}
					if err := ring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
						t.Fatal(err)
					}
					public, err := ssh.NewPublicKey(pub)
					if err != nil {
						t.Fatal(err)
					}
					m.opts.Pubkey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public)))
					block, err := ssh.MarshalPrivateKey(key, "")
					if err != nil {
						t.Fatal(err)
					}
					m.opts.ProofIdentity = filepath.Join(t.TempDir(), "id")
					if err := os.WriteFile(m.opts.ProofIdentity, pem.EncodeToMemory(block), 0600); err != nil {
						t.Fatal(err)
					}
				}
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					agent.ServeAgent(ring, conn)
				}()
			} else {
				m.opts.SSH.IdentityFile, _ = testProofIdentity(t)
			}
			if name == "matching agent" || name == "sibling fallback" {
				m.run("")
				want := ""
				if name == "sibling fallback" {
					want = m.opts.ProofIdentity
				}
				if m.dials[1].IdentityFile != want {
					t.Fatalf("proof identity = %q, want %q", m.dials[1].IdentityFile, want)
				}
				return
			}
			m.run("SSH proofs require")
			if len(m.dials) != 0 {
				t.Fatal("connected without matching proof key")
			}
		})
	}
}

func TestPersonalDevice(t *testing.T) {
	m := newHost(t)
	m.opts.Tag = ""
	out := m.run("")
	m.sequence("tailscale up --auth-key=file:" + secretPath)
	m.forbid("--advertise-tags")
	if !strings.Contains(out, "Joined without --tag") || strings.Contains(out, "Tailscale ACL snippet") {
		t.Fatal(out)
	}
}

func TestDefaultProofIdentity(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	for _, explicit := range []bool{false, true} {
		m := newHost(t)
		m.opts.SSH.IdentityFile = ""
		m.opts.SSH.PromptPassword = func(string) (string, error) { return "", nil }
		m.opts.ProofIdentity, m.opts.Pubkey = testProofIdentity(t)
		login := m.opts.ProofIdentity
		if explicit {
			login, _ = testProofIdentity(t)
			m.opts.SSH.IdentityFile = login
		}
		m.run("")
		if len(m.dials) != 3 || m.dials[0].IdentityFile != login {
			t.Fatal(m.dials)
		}
		for _, cfg := range m.dials[1:] {
			if cfg.IdentityFile != m.opts.ProofIdentity {
				t.Fatal(cfg.IdentityFile)
			}
		}
	}
}

func TestEncryptedProofSibling(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	m := newHost(t)
	m.opts.SSH.IdentityFile = ""
	m.opts.ProofIdentity, m.opts.Pubkey = testProofIdentity(t)
	data, err := os.ReadFile(m.opts.ProofIdentity)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.opts.ProofIdentity, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	m.run("passphrase-protected. Load it with ssh-add")
	if len(m.dials) != 0 {
		t.Fatal("unexpected dial")
	}
}

func TestRejectInvalidAuthKeyEnv(t *testing.T) {
	m := newHost(t)
	m.opts.AllowBrowser = true
	m.opts.AuthKeyEnv = "tskey-auth-FAKE123"
	err := Run(t.Context(), m.opts, m.dial, &bytes.Buffer{})
	if !errors.Is(err, ErrUsage) || strings.Contains(err.Error(), m.opts.AuthKeyEnv) || len(m.dials) != 0 {
		t.Fatal("invalid environment name was accepted or disclosed")
	}
}
