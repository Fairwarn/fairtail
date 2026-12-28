// Package osprofile describes how to inspect supported systemd hosts.
package osprofile

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Read runs a read-only command and returns its standard output.
type Read func(argv ...string) (string, error)

type Profile struct {
	ID, Version           string
	SSHService, SSHSocket string
	CheckUpdates          func(Read) (string, error)
}

// Detect reads only the release fields needed for selection. Never source
// os-release as shell code.
func Detect(read Read) (Profile, error) {
	release, err := read("cat", "/etc/os-release")
	if err != nil {
		return Profile{}, err
	}
	var id, version string
	for line := range strings.SplitSeq(release, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		switch key {
		case "ID":
			id = value
		case "VERSION_ID":
			version = value
		}
	}
	if id == "" || version == "" {
		return Profile{}, errors.New("missing ID or VERSION_ID in /etc/os-release")
	}
	if id == "debian" && (version == "12" || version == "13") || id == "ubuntu" && version == "24.04" {
		return Profile{ID: id, Version: version, SSHService: "ssh.service", SSHSocket: "ssh.socket", CheckUpdates: checkAPT}, nil
	}
	return Profile{}, fmt.Errorf("unsupported OS %q %q (expected Debian 12/13 or Ubuntu 24.04)", id, version)
}

// ActiveState also reports inactive for absent units, unlike is-active
// which returns a nonzero exit code for an inactive unit.
func ActiveState(read Read, unit string) (string, error) {
	state, err := read("systemctl", "show", "--property=ActiveState", "--value", unit)
	return strings.TrimSpace(state), err
}

// SSHUnit returns the unit that owns the listening sockets. The service
// can also be active after the first connection to a socket unit.
func (p Profile) SSHUnit(read Read) (string, error) {
	state, err := ActiveState(read, p.SSHSocket)
	if err != nil {
		return "", err
	}
	switch state {
	case "active":
		return p.SSHSocket, nil
	case "inactive":
		state, err = ActiveState(read, p.SSHService)
		if err != nil {
			return "", err
		}
		if state == "active" {
			return p.SSHService, nil
		}
		return "", fmt.Errorf("%s state %q, expected active", p.SSHService, state)
	default:
		return "", fmt.Errorf("%s state %q", p.SSHSocket, state)
	}
}

func checkAPT(read Read) (string, error) {
	for _, unit := range []string{"apt-daily.timer", "apt-daily-upgrade.timer"} {
		enabled, err := read("systemctl", "is-enabled", unit)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(enabled) != "enabled" {
			return "", fmt.Errorf("%s is not enabled", unit)
		}
		state, err := ActiveState(read, unit)
		if err != nil {
			return "", err
		}
		if state != "active" {
			return "", fmt.Errorf("%s state %q, expected active", unit, state)
		}
	}
	config, err := read("apt-config", "dump")
	if err != nil {
		return "", err
	}
	var refresh, upgrades uint64
	for line := range strings.SplitSeq(config, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		var interval uint64
		if len(fields) == 2 && len(fields[1]) >= 3 && strings.HasPrefix(fields[1], `"`) && strings.HasSuffix(fields[1], `";`) {
			if n, err := strconv.ParseUint(fields[1][1:len(fields[1])-2], 10, 32); err == nil {
				interval = n
			}
		}
		switch strings.ToLower(fields[0]) {
		case "apt::periodic::enable":
			if interval == 0 {
				return "", errors.New("APT::Periodic::Enable is disabled")
			}
		case "apt::periodic::update-package-lists":
			refresh = interval
		case "apt::periodic::unattended-upgrade":
			upgrades = interval
		}
	}
	if refresh == 0 {
		return "", errors.New("expected non-zero APT::Periodic::Update-Package-Lists")
	}
	if upgrades == 0 {
		return "", errors.New("expected non-zero APT::Periodic::Unattended-Upgrade")
	}
	return fmt.Sprintf("APT timers enabled and active, package list interval %dd, unattended upgrade interval %dd", refresh, upgrades), nil
}
