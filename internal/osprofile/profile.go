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

type unitState struct {
	load, active, enabled string
}

func inspectUnit(read Read, unit string) (unitState, error) {
	output, err := read("systemctl", "show", "--property=LoadState,ActiveState,UnitFileState", unit)
	if err != nil {
		return unitState{}, err
	}
	var state unitState
	for line := range strings.SplitSeq(output, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "LoadState":
			state.load = value
		case "ActiveState":
			state.active = value
		case "UnitFileState":
			state.enabled = value
		}
	}
	return state, nil
}

// SSHUnit identifies socket activation even when the service is running.
// For service activation, require the same configuration after a reboot.
func (p Profile) SSHUnit(read Read) (string, error) {
	socket, err := inspectUnit(read, p.SSHSocket)
	if err != nil {
		return "", err
	}
	if socket.active == "active" {
		return p.SSHSocket, nil
	}
	// A missing unit has an empty UnitFileState. A runtime mask or
	// runtime enablement can disappear at reboot.
	off := socket.load == "not-found" && socket.enabled == "" ||
		socket.load == "masked" && socket.enabled == "masked" ||
		socket.load == "loaded" && socket.enabled == "disabled"
	if socket.active != "inactive" || !off {
		return "", fmt.Errorf("%s must be inactive and disabled, masked or absent (got %q, %q, %q)", p.SSHSocket, socket.load, socket.active, socket.enabled)
	}
	service, err := inspectUnit(read, p.SSHService)
	if err != nil {
		return "", err
	}
	if service.load != "loaded" || service.active != "active" || service.enabled != "enabled" {
		return "", fmt.Errorf("%s must be active and enabled (got %q, %q, %q)", p.SSHService, service.load, service.active, service.enabled)
	}
	return p.SSHService, nil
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
	status, err := read("dpkg-query", "-W", "-f=${Status}", "unattended-upgrades")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(status) != "install ok installed" {
		return "", fmt.Errorf("unattended-upgrades is not installed (status %q)", strings.TrimSpace(status))
	}
	return fmt.Sprintf("unattended-upgrades installed, APT timers enabled and active, package list interval %dd, unattended upgrade interval %dd", refresh, upgrades), nil
}
