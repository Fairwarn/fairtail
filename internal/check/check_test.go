package check

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/sshclient"
)

const (
	unitShow         = "systemctl show --property=LoadState,ActiveState,UnitFileState "
	serviceState     = unitShow + "ssh.service"
	socketState      = unitShow + "ssh.socket"
	packageStatus    = "dpkg-query -W -f=${Status} unattended-upgrades"
	active           = "systemctl show --property=ActiveState --value "
	listen           = "systemctl show --property=Listen --value ssh.socket"
	dropIn           = "cat /etc/systemd/system/ssh.service.d/wait-for-tailscale.conf"
	sshd             = "/usr/sbin/sshd -T"
	nft              = "/usr/sbin/nft list ruleset"
	failed           = "systemctl --failed --no-legend --plain"
	sudo             = "sudo -n -- "
	ss               = "ss -H -tulnp"
	rootConfig       = sshd + " -C user=root,host=localhost,addr=127.0.0.1"
	loginConfig      = sshd + " -C user=ops,host=localhost,addr=100.64.0.12"
	mainConfig       = "cat /etc/ssh/sshd_config"
	sshDropIn        = "/etc/ssh/sshd_config.d/00-fairtail.conf"
	sshFiles         = "find -H /etc/ssh/sshd_config.d -mindepth 1 -maxdepth 1 -name *.conf -print0"
	ufwCheck         = "sh -c " + configPresence + " sh /etc/ufw /etc/ufw/ufw.conf"
	sshDefaultsCheck = "sh -c " + configPresence + " sh /etc/default /etc/default/ssh"
	sshDefaultsFile  = "cat /etc/default/ssh"
	ufwFile          = "cat /etc/ufw/ufw.conf"
)

type fakeRunner struct {
	sshclient.Runner // Any file write panics.
	t                *testing.T
	output           map[string]string
	failures         map[string]sshclient.Result
	calls            []string
}

func healthy(t *testing.T) *fakeRunner {
	files, err := render.Files(render.Config{IP: "100.64.0.12", User: "ops"})
	if err != nil {
		t.Fatal(err)
	}
	return &fakeRunner{t: t, output: map[string]string{
		"cat /etc/os-release":                   "ID=debian\nVERSION_ID=\"13\"\n",
		"id -u":                                 "0\n",
		"ip -j address show dev tailscale0":     link,
		ss:                                      sockets,
		socketState:                             "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n",
		serviceState:                            "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
		packageStatus:                           "install ok installed",
		sshd:                                    config,
		rootConfig:                              config,
		loginConfig:                             config,
		sshFiles:                                sshDropIn + "\x00",
		mainConfig:                              "# Match User example\nInclude /etc/ssh/sshd_config.d/*.conf",
		"cat " + sshDropIn:                      files[0].Content,
		dropIn:                                  files[1].Content,
		nft:                                     files[2].Content,
		sshDefaultsCheck:                        "present",
		sshDefaultsFile:                         "SSHD_OPTS=\n",
		ufwCheck:                                "absent\n",
		active + "firewalld.service":            "inactive",
		"systemctl is-enabled nftables.service": "enabled",
		"systemctl is-enabled apt-daily.timer":  "enabled",
		"systemctl is-enabled apt-daily-upgrade.timer": "enabled",
		active + "apt-daily.timer":                     "active",
		active + "apt-daily-upgrade.timer":             "active",
		"apt-config dump":                              files[4].Content,
		failed:                                         "",
	}, failures: map[string]sshclient.Result{}}
}

func (f *fakeRunner) Run(ctx context.Context, argv ...string) (sshclient.Result, error) {
	f.t.Helper()
	cmd := strings.Join(argv, " ")
	f.calls = append(f.calls, cmd)
	if result, ok := f.failures[cmd]; ok {
		return result, errors.New("remote error")
	}
	out, ok := f.output[cmd]
	if !ok {
		f.t.Fatalf("unexpected command %q", argv)
	}
	return sshclient.Result{Stdout: out}, nil
}

func (f *fakeRunner) check(opts Options, failedIDs ...string) Report {
	f.t.Helper()
	opts.LoginUser = "ops"
	report, err := Run(f.t.Context(), f, "example.org", opts)
	if err != nil || report.Host != "example.org" || report.Passed != (len(failedIDs) == 0) || len(report.Checks) != 5 {
		f.t.Fatalf("%+v err %v", report, err)
	}
	for i, id := range []string{"listeners", "ssh", "boot", "firewall", "health"} {
		row := report.Checks[i]
		if row.ID != id || row.Name == "" || row.Detail == "" || row.Summary == "" || row.Passed == slices.Contains(failedIDs, id) {
			f.t.Fatalf("unexpected check %+v, expected failures %v", row, failedIDs)
		}
	}
	return report
}

func TestReadOnly(t *testing.T) {
	for _, mode := range []string{"root", "sudo", "no-sudo"} {
		t.Run(mode, func(t *testing.T) {
			f := healthy(t)
			switch mode {
			case "sudo":
				f.output["id -u"] = "1000"
				f.failures["cat "+sshDropIn] = sshclient.Result{ExitCode: 1, Stderr: "permission denied"}
				f.output[sudo+"cat "+sshDropIn] = f.output["cat "+sshDropIn]
				for _, cmd := range []string{sshd, rootConfig, loginConfig, ss, nft} {
					f.output[sudo+cmd] = f.output[cmd]
					delete(f.output, cmd)
				}
			case "no-sudo":
				delete(f.output, "id -u")
			}
			f.check(Options{NoSudo: mode == "no-sudo"})
			for cmd := range f.output {
				if !slices.Contains(f.calls, cmd) {
					t.Errorf("missing %q", cmd)
				}
			}
		})
	}
}

func TestSocketActivation(t *testing.T) {
	f := healthy(t)
	f.output["cat /etc/os-release"] = "ID=ubuntu\nVERSION_ID=24.04"
	f.output[socketState] = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"
	f.output[listen] = "100.64.0.12:22 (Stream)"
	blocked := f.check(Options{}, "ssh", "boot")
	if !strings.Contains(blocked.Checks[1].Detail, "disable it and enable ssh.service") {
		t.Fatal(blocked)
	}
	f.output[listen] += " 0.0.0.0:22 (Stream)"
	report := f.check(Options{}, "ssh", "boot")
	if !strings.Contains(report.Checks[1].Detail, "0.0.0.0:22") {
		t.Fatal(report)
	}
	f.failures[listen] = sshclient.Result{ExitCode: 1, Stderr: "unavailable"}
	f.check(Options{}, "ssh", "boot")
}

func TestProbeFailures(t *testing.T) {
	for _, tc := range []struct{ cmd, output, failedID string }{
		{ufwCheck, "unknown", "firewall"},
		{"systemctl is-enabled nftables.service", "disabled", "firewall"},
		{"systemctl is-enabled nftables.service", "enabled-runtime", "firewall"},
		{active + "firewalld.service", "active", "firewall"},
		{failed, "example.service loaded failed failed Example", "health"},
		{"apt-config dump", "", "health"},
		{packageStatus, "deinstall ok config-files", "health"},
		{active + "apt-daily.timer", "inactive", "health"},
		{active + "apt-daily-upgrade.timer", "inactive", "health"},
		{"systemctl is-enabled apt-daily.timer", "disabled", "health"},
		{"systemctl is-enabled apt-daily-upgrade.timer", "disabled", "health"},
		{rootConfig, config + "permitrootlogin yes", "ssh"},
		{loginConfig, config + "passwordauthentication yes", "ssh"},
		{mainConfig, "   mATch User root", "ssh"},
		{"cat " + sshDropIn, "Match=all", "ssh"},
		{sshFiles, "truncated", "ssh"},
		{dropIn, "", "boot"},
		{ss, "bad", "listeners"},
		{sshd, "", "ssh"},
		{nft, "", "firewall"},
	} {
		f := healthy(t)
		f.output[tc.cmd] = tc.output
		f.check(Options{}, tc.failedID)
		f.failures[tc.cmd] = sshclient.Result{ExitCode: 1, Stderr: "permission denied"}
		report := f.check(Options{}, tc.failedID)
		for _, row := range report.Checks {
			if !row.Passed && (!strings.Contains(row.Detail, "permission denied") || !strings.Contains(row.Detail, tc.cmd)) {
				t.Fatal(row)
			}
		}
	}
	f := healthy(t)
	f.output["id -u"] = "1000"
	for _, cmd := range []string{ss, rootConfig, loginConfig} {
		f.output[sudo+cmd] = f.output[cmd]
	}
	for _, cmd := range []string{sshd, nft} {
		f.failures[sudo+cmd] = sshclient.Result{ExitCode: 1, Stderr: "sudo: a password is required"}
	}
	report := f.check(Options{}, "ssh", "firewall")
	for _, i := range []int{1, 3} {
		if !strings.Contains(report.Checks[i].Detail, "sudo: a password is required") {
			t.Fatal(report)
		}
	}
}

func TestPrerequisites(t *testing.T) {
	f := healthy(t)
	f.output["cat /etc/os-release"] = "ID=debian\nVERSION_ID=11"
	report := f.check(Options{}, "listeners", "ssh", "boot", "firewall", "health")
	if !strings.Contains(report.Checks[0].Detail, "unsupported OS") || len(f.calls) != 1 {
		t.Fatal(report, f.calls)
	}
	f = healthy(t)
	f.output["ip -j address show dev tailscale0"] = "[]"
	f.check(Options{}, "listeners", "ssh")
	f = healthy(t)
	f.output[serviceState] = "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n"
	f.check(Options{}, "ssh", "boot")
}

func TestTransportFailure(t *testing.T) {
	f := healthy(t)
	f.failures[sshd] = sshclient.Result{ExitCode: -1}
	if _, err := Run(t.Context(), f, "example.org", Options{}); err == nil || f.calls[len(f.calls)-1] != sshd {
		t.Fatalf("err %v calls %v", err, f.calls)
	}
}

func TestUDPOwners(t *testing.T) {
	const row = `udp   UNCONN 0      0          0.0.0.0:41641      0.0.0.0:*    users:(("tailscaled",pid=101,fd=3))`
	f := healthy(t)
	f.output[ss] = row + `
udp UNCONN 0      0        [::]:51820       [::]:* users:(("tailscaled",pid=101,fd=4))
udp UNCONN 0      0      192.0.2.1%eth0:68 0.0.0.0:* users:(("systemd-network",pid=102,fd=5))
udp UNCONN 0      0        [::]%eth0:546    [::]:* users:(("dhclient",pid=103,fd=6))
udp UNCONN 0      0           0.0.0.0:68 0.0.0.0:* users:(("dhcpcd",pid=104,fd=3))
tcp LISTEN 0      128   100.64.0.12:22   0.0.0.0:* users:(("sshd",pid=105,fd=3),("systemd",pid=1,fd=10))`
	f.output["readlink /proc/101/exe"] = "/usr/sbin/tailscaled\n"
	f.output["readlink /proc/102/exe"] = "/usr/lib/systemd/systemd-networkd\n"
	f.output["readlink /proc/103/exe"] = "/usr/sbin/dhclient\n"
	f.output["readlink /proc/104/exe"] = "/usr/sbin/dhcpcd\n"
	report := f.check(Options{})
	for _, detail := range []string{"tailscaled 0.0.0.0:41641", "tailscaled [::]:51820", "systemd-networkd 192.0.2.1%eth0:68", "dhclient [::]%eth0:546", "dhcpcd 0.0.0.0:68"} {
		if !strings.Contains(report.Checks[0].Detail, detail) {
			t.Errorf("missing %s in %s", detail, report.Checks[0].Detail)
		}
	}
	f.output["readlink /proc/101/exe"] = "/usr/sbin/tailscaled (deleted)\n"
	f.output["readlink /proc/103/exe"] = "/usr/sbin/dhclient (deleted)\n"
	f.check(Options{})
	for _, bad := range []string{
		strings.Replace(row, "tailscaled", "dhclient", 1),
		strings.Replace(row, "tailscaled", "other", 1),
		strings.Replace(row, "tailscaled", "tailscaled2", 1),
		strings.Replace(row, "udp   UNCONN", "tcp   LISTEN", 1),
		strings.Replace(row, "))", `),("other",pid=100,fd=3))`, 1),
		strings.Replace(row, "pid=101", "pid=abc", 1),
		"udp UNCONN 0 0 *:68 *:*",
		"udp UNCONN 0 0 *:41641 *:*",
	} {
		f.output[ss] = bad
		f.check(Options{}, "listeners")
	}
	f.output[ss] = row
	f.output["readlink /proc/101/exe"] = "/tmp/tailscaled"
	f.check(Options{AllowPublicTCP: []int{41641}}, "listeners")
	f.failures["readlink /proc/101/exe"] = sshclient.Result{ExitCode: 1, Stderr: "permission denied"}
	f.check(Options{}, "listeners")
}

func TestUFWConfig(t *testing.T) {
	f := healthy(t)
	f.output[ufwCheck] = "present"
	f.output[ufwFile] = "# ENABLED=yes\nENABLED=no\n"
	f.check(Options{})
	for _, enabled := range []string{"ENABLED=yes", " ENABLED = 'yes' # on", "ENABLED=\"YES\""} {
		f.output[ufwFile] = enabled
		f.check(Options{}, "firewall")
	}
	f.failures[ufwFile] = sshclient.Result{ExitCode: 1, Stderr: "permission denied"}
	f.check(Options{}, "firewall")
}

func TestBootOrdering(t *testing.T) {
	f := healthy(t)
	contents := f.output[dropIn]
	for _, bad := range []string{
		"# After=tailscaled.service\n# ExecStartPre=wait tailscale0",
		strings.Replace(contents, "After=", "# After=", 1),
		strings.Replace(contents, "ExecStartPre=", ";ExecStartPre=", 1),
		strings.Replace(contents, "[Service]", "[Unit]", 1),
		strings.Replace(contents, "tailscaled.service\n\n", "other.service\n\n", 1),
		contents + "\nExecStartPre=\n",
		"[Unit]\nAfter=tailscaled.service\n[Service]\nExecStartPre=/bin/true # tailscale0",
		contents + "\n[Unit]\nAfter=\n",
	} {
		if bootOrdering(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSSHBootStates(t *testing.T) {
	for _, tc := range []struct {
		unit, state string
		ok          bool
	}{
		{socketState, "LoadState=masked\nActiveState=inactive\nUnitFileState=masked", true},
		{socketState, "LoadState=not-found\nActiveState=inactive\nUnitFileState=", true},
		{socketState, "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled", false},
		{socketState, "LoadState=masked\nActiveState=inactive\nUnitFileState=masked-runtime", false},
		{socketState, "LoadState=loaded\nActiveState=inactive\nUnitFileState=", false},
		{serviceState, "LoadState=loaded\nActiveState=active\nUnitFileState=disabled", false},
		{serviceState, "LoadState=loaded\nActiveState=active\nUnitFileState=enabled-runtime", false},
	} {
		f := healthy(t)
		f.output[tc.unit] = tc.state
		if tc.ok {
			f.check(Options{})
		} else {
			f.check(Options{}, "ssh", "boot")
		}
	}
}

func TestPreflightWithoutNFT(t *testing.T) {
	f := healthy(t)
	f.output["sh -c test -x /usr/sbin/nft || echo missing"] = "missing\n"
	delete(f.output, nft)
	err := Preflight(func(args ...string) (string, error) {
		result, err := f.Run(t.Context(), args...)
		return result.Stdout, err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{ufwCheck, active + "firewalld.service", mainConfig, sshDefaultsCheck, failed} {
		if !slices.Contains(f.calls, cmd) {
			t.Errorf("skipped %q", cmd)
		}
	}
}
