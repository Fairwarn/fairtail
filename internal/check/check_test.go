package check

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/sshclient"
)

const (
	active = "systemctl show --property=ActiveState --value "
	listen = "systemctl show --property=Listen --value ssh.socket"
	dropIn = "cat /etc/systemd/system/ssh.service.d/wait-for-tailscale.conf"
	sshd   = "/usr/sbin/sshd -T"
	nft    = "/usr/sbin/nft list ruleset"
	failed = "systemctl --failed --no-legend --plain"
	sudo   = "sudo -n -- "
)

type fakeRunner struct {
	sshclient.Runner // Any file write panics.
	t                *testing.T
	output           map[string]string
	failures         map[string]sshclient.Result
	calls            []string
}

func healthy(t *testing.T) *fakeRunner {
	return &fakeRunner{t: t, output: map[string]string{
		"cat /etc/os-release":               "ID=debian\nVERSION_ID=\"13\"\n",
		"id -u":                             "0\n",
		"ip -j address show dev tailscale0": link,
		"ss -tuln":                          sockets,
		active + "ssh.socket":               "inactive\n",
		active + "ssh.service":              "active\n",
		sshd:                                config,
		dropIn:                              "[Unit]\nAfter=tailscaled.service",
		nft:                                 ruleset,
		active + "ufw.service":              "inactive",
		active + "firewalld.service":        "inactive",
		"systemctl is-enabled unattended-upgrades.service": "enabled\n",
		active + "unattended-upgrades.service":             "active",
		"apt-config dump":                                  `APT::Periodic::Unattended-Upgrade "1";`,
		failed:                                             "",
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
				for _, cmd := range []string{sshd, nft} {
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
	f.output[active+"ssh.socket"] = "active"
	f.output[listen] = "100.64.0.12:22 (Stream)"
	socketDropIn := strings.ReplaceAll(dropIn, "ssh.service", "ssh.socket")
	delete(f.output, dropIn)
	f.output[socketDropIn] = "[Unit]\nAfter=tailscaled.service"
	f.check(Options{})
	f.output[listen] += " 0.0.0.0:22 (Stream)"
	report := f.check(Options{}, "ssh")
	if !strings.Contains(report.Checks[1].Detail, "0.0.0.0:22") {
		t.Fatal(report)
	}
	f.failures[listen] = sshclient.Result{ExitCode: 1, Stderr: "unavailable"}
	f.output[socketDropIn] = ""
	f.check(Options{}, "ssh", "boot")
}

func TestProbeFailures(t *testing.T) {
	for _, tc := range []struct{ cmd, output, failedID string }{
		{active + "ufw.service", "active", "firewall"},
		{active + "firewalld.service", "active", "firewall"},
		{active + "ufw.service", "", "firewall"},
		{failed, "example.service loaded failed failed Example", "health"},
		{"apt-config dump", "", "health"},
		{active + "unattended-upgrades.service", "inactive", "health"},
		{"systemctl is-enabled unattended-upgrades.service", "disabled", "health"},
		{dropIn, "", "boot"},
		{"ss -tuln", "bad", "listeners"},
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
	f.output[active+"ssh.service"] = "inactive"
	f.check(Options{}, "ssh", "boot")
}

func TestTransportFailure(t *testing.T) {
	f := healthy(t)
	f.failures[sshd] = sshclient.Result{ExitCode: -1}
	if _, err := Run(t.Context(), f, "example.org", Options{}); err == nil || f.calls[len(f.calls)-1] != sshd {
		t.Fatalf("err %v calls %v", err, f.calls)
	}
}
