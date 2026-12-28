// Package render builds the preview and installation files from validated inputs.
package render

import (
	"embed"
	"strings"
	"text/template"
)

//go:embed templates/*
var files embed.FS

var templates = template.Must(template.ParseFS(files, "templates/*"))

type Config struct {
	User, IP string
	Ports    []int
}

type File struct {
	Path, Content string
}

func execute(name string, data any) (string, error) {
	var b strings.Builder
	err := templates.ExecuteTemplate(&b, name, data)
	return b.String(), err
}

func Files(config Config) ([]File, error) {
	lockdown, err := Lockdown(config)
	if err != nil {
		return nil, err
	}
	base, err := Base()
	if err != nil {
		return nil, err
	}
	return append(lockdown, base...), nil
}

type target struct{ name, path string }

func Lockdown(config Config) ([]File, error) {
	return build(config, []target{
		{"ssh", "/etc/ssh/sshd_config.d/00-fairtail.conf"},
		{"systemd", "/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf"},
		{"nftables", "/etc/nftables.conf"},
	})
}

func Base() ([]File, error) {
	return build(Config{}, []target{
		{"sysctl", "/etc/sysctl.d/99-fairtail.conf"},
		{"upgrades", "/etc/apt/apt.conf.d/50unattended-upgrades-fairtail"},
		{"resolved", "/etc/systemd/resolved.conf.d/99-fairtail.conf"},
	})
}

func build(config Config, targets []target) ([]File, error) {
	var out []File
	for _, target := range targets {
		content, err := execute(target.name, config)
		if err != nil {
			return nil, err
		}
		out = append(out, File{target.path, content})
	}
	return out, nil
}

func ACL(tag, admin, testSrc string, port int) (string, error) {
	if tag == "" {
		return "", nil
	}
	if port == 0 {
		port = 22
	}
	return execute("acl", struct {
		Tag, Admin, TestSrc string
		Port                int
	}{tag, admin, testSrc, port})
}

const NFTReadme = `# Fairtail manages this file. Put custom rules in a separate file such as 10-local.nft.
# Each .nft file loads inside table inet fairtail. For example:
# chain input {
#     ip saddr 192.0.2.1 drop
# }
# fairtail check still requires default-deny input and forward policies
# and checks public listeners against the declared ports.
`
