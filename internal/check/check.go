// Package check audits a host over an existing SSH connection.
package check

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/Fairwarn/fairtail/internal/osprofile"
	"github.com/Fairwarn/fairtail/internal/sshclient"
)

type Options struct {
	LoginUser      string
	AllowPublicTCP []int
	NoSudo         bool
}

type Report struct {
	Host   string        `json:"host"`
	Passed bool          `json:"passed"`
	Checks []CheckResult `json:"checks"`
}

type CheckResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Summary string `json:"summary"`
	Detail  string `json:"detail"`
}

type audit struct {
	read, privileged osprofile.Read
	useSudo          bool
	profile          osprofile.Profile
	opts             Options
	ips              addresses
	ipErr            error
	unit             string
	unitErr          error
}

// Run reports remote command failures as drift. If SSH cannot deliver an
// exit status there is no reliable report, so return a connection error.
func Run(ctx context.Context, runner sshclient.Runner, host string, opts Options) (Report, error) {
	var transport error
	read := func(argv ...string) (string, error) {
		if transport != nil {
			return "", transport
		}
		result, err := runner.Run(ctx, argv...)
		command := strings.Join(argv, " ")
		if result.ExitCode < 0 || err != nil && result.ExitCode == 0 {
			if err == nil {
				err = errors.New("missing SSH exit status")
			}
			transport = fmt.Errorf("%s: %w", command, err)
			return "", transport
		}
		if result.ExitCode != 0 {
			detail := strings.TrimSpace(result.Stderr)
			if detail == "" && argv[0] == "systemctl" {
				detail = strings.TrimSpace(result.Stdout)
			}
			return "", fmt.Errorf("%s exited %d: %.512q", command, result.ExitCode, detail)
		}
		return result.Stdout, nil
	}

	profile, osErr := osprofile.Detect(read)
	a := audit{read: read, privileged: read, profile: profile, opts: opts}
	if osErr == nil {
		if !opts.NoSudo {
			a.privileged, a.useSudo = privilegedReader(read)
		}
		link, err := read("ip", "-j", "address", "show", "dev", "tailscale0")
		if err != nil {
			a.ipErr = err
		} else {
			a.ips, a.ipErr = tailscaleIPs(link)
		}
		a.unit, a.unitErr = profile.SSHUnit(read)
	}

	report := Report{Host: host, Passed: true}
	for _, test := range []struct {
		id, name, summary string
		run               func() (string, error)
	}{
		{"listeners", "Public listeners", "Only expected binds", a.publicListeners},
		{"ssh", "SSH configuration", "Restricted SSH", a.ssh},
		{"boot", "SSH boot ordering", "SSH waits for Tailscale", a.boot},
		{"firewall", "Firewall", "Default deny", a.firewall},
		{"health", "Updates and systemd", "Updates enabled, no failed units", a.health},
	} {
		row := CheckResult{ID: test.id, Name: test.name, Summary: test.summary}
		err := osErr
		if err == nil {
			row.Detail, err = test.run()
		}
		if transport != nil {
			return Report{}, transport
		}
		row.Passed = err == nil
		if err != nil {
			report.Passed = false
			row.Summary, row.Detail = test.name+" failed", err.Error()
		}
		report.Checks = append(report.Checks, row)
	}
	return report, nil
}

func privilegedReader(read osprofile.Read) (osprofile.Read, bool) {
	uid, err := read("id", "-u")
	n, parseErr := strconv.ParseUint(strings.TrimSpace(uid), 10, 32)
	if err == nil && parseErr != nil {
		err = errors.New("cannot determine remote uid")
	}
	if err != nil {
		return func(...string) (string, error) { return "", err }, false
	}
	if n == 0 {
		return read, false
	}
	return func(argv ...string) (string, error) {
		return read(append([]string{"sudo", "-n", "--"}, argv...)...)
	}, true
}

// Some packaged drop-ins are readable only by root.
func (a audit) readConfig(file string) (string, error) {
	text, err := a.read("cat", file)
	if err != nil && a.useSudo {
		return a.privileged("cat", file)
	}
	return text, err
}

// Distinguish a missing optional file from an inaccessible parent or a
// dangling symlink. Pass paths as separate literal arguments.
const configPresence = `if [ -d "$1" ] && [ ! -x "$1" ]; then exit 1; fi
if [ -e "$2" ] || [ -L "$2" ]; then echo present; else echo absent; fi`

func (a audit) optionalConfig(file string) (string, error) {
	state, err := a.read("sh", "-c", configPresence, "sh", path.Dir(file), file)
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(state) {
	case "absent":
		return "", nil
	case "present":
		return a.readConfig(file)
	default:
		return "", fmt.Errorf("cannot determine whether %s exists", file)
	}
}

func (a audit) publicListeners() (string, error) {
	output, err := a.privileged("ss", "-H", "-tulnp")
	if err != nil {
		return "", err
	}
	detail, err := listeners(output, a.ips, a.opts.AllowPublicTCP, a.privileged)
	return detail, errors.Join(a.ipErr, err)
}

func (a audit) health() (string, error) {
	updates, updatesErr := a.profile.CheckUpdates(a.read)
	return updates + ", 0 failed units", errors.Join(updatesErr, a.failedUnits())
}

func (a audit) failedUnits() error {
	units, err := a.read("systemctl", "--failed", "--no-legend", "--plain")
	if err == nil && strings.TrimSpace(units) != "" {
		err = fmt.Errorf("failed systemd units: %q", strings.TrimSpace(units))
	}
	return err
}
