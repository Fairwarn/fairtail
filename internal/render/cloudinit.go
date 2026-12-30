package render

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/Fairwarn/fairtail/internal/up/scripts"
)

const bootstrapPath = "/usr/local/sbin/fairtail-cloud-init.sh"

// CloudInit takes a validated admin, canonical SSH key, optional tag and SSH port.
func CloudInit(config Config, key, tag string, port int) (string, error) {
	config.IP = "$ip"
	files, err := Files(config)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, `#cloud-config
# Inject a single-use Tailscale auth key via your provider or Terraform secret variable.
# Replace REPLACE_WITH_TAILSCALE_AUTH_KEY in /run/fairtail.auth (root:root 0600)
# before runcmd. Keep the key out of cached user-data.
users:
  - default
  - name: %q
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    ssh_authorized_keys:
      - %q
write_files:
`, config.User, key)
	write := func(path, mode, content string) {
		fmt.Fprintf(&b, `  - path: %s
    permissions: '%s'
    defer: true
    encoding: b64
    content: %s
`, path, mode, base64.StdEncoding.EncodeToString([]byte(content)))
	}
	var ssh string
	var paths []string
	files = append(files, File{"/etc/nftables.d/00-fairtail-readme.nft", NFTReadme})
	for _, f := range files {
		if f.Path == "/etc/ssh/sshd_config.d/00-fairtail.conf" {
			ssh = f.Content
			if port != 22 {
				ssh = fmt.Sprintf("Port %d\n", port) + ssh
			}
			continue
		}
		paths = append(paths, f.Path)
		write("/run/fairtail-cloud-init"+f.Path, "0644", f.Content)
	}
	script, err := execute("cloud-init.sh", struct {
		APT, Packages, Tailscale, SSH, StandaloneSSH, Tag, User, Key string
		Paths                                                        []string
	}{scripts.APT, scripts.Packages, scripts.Tailscale, ssh, scripts.StandaloneSSH, tag, config.User, key, paths})
	if err != nil {
		return "", err
	}
	write(bootstrapPath, "0700", script)
	fmt.Fprintf(&b, "runcmd:\n  - [%s]\n", bootstrapPath)
	return b.String(), nil
}
