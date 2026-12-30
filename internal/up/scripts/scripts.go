// Package scripts shares installation steps between up and cloud-init.
package scripts

import _ "embed"

//go:embed apt.sh
var APT string

//go:embed packages.sh
var Packages string

//go:embed tailscale.sh
var Tailscale string

//go:embed stop-sshd.sh
var StopSSHD string

// StandaloneSSH runs under sh -e after the SSH configuration has been validated.
var StandaloneSSH = "systemctl disable --now ssh.socket\n" + StopSSHD + `systemctl enable ssh.service
systemctl start ssh.service
systemctl is-active --quiet ssh.service`
