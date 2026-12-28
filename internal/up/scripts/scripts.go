// Package scripts shares installation steps between up and cloud-init.
package scripts

import _ "embed"

//go:embed apt.sh
var APT string

//go:embed packages.sh
var Packages string

//go:embed tailscale.sh
var Tailscale string
