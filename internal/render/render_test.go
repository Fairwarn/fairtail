package render

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFiles(t *testing.T) {
	for _, ports := range [][]int{nil, {80, 443}} {
		files, err := Files(Config{"ops", "100.64.0.42", ports})
		if err != nil || len(files) != 6 {
			t.Fatal(files, err)
		}
		want := []struct {
			path  string
			lines []string
		}{
			{"/etc/ssh/sshd_config.d/00-fairtail.conf", []string{
				"PermitRootLogin no",
				"PasswordAuthentication no",
				"KbdInteractiveAuthentication no",
				"AuthenticationMethods publickey",
				"AllowUsers ops",
				"X11Forwarding no",
				"MaxAuthTries 3",
				"LoginGraceTime 30",
				"ListenAddress 127.0.0.1",
				"ListenAddress 100.64.0.42",
			}},
			{"/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf", []string{
				"Wants=tailscaled.service",
				"After=tailscaled.service",
				"ExecStartPre=",
				"until ip -4 -o addr show dev tailscale0",
				"sleep 1",
			}},
			{"/etc/nftables.conf", []string{
				"table inet fairtail\ndelete table inet fairtail\n\ntable inet fairtail {",
				"hook input priority filter; policy drop;",
				`iifname "lo" accept`,
				"ct state established,related accept",
				`iifname "tailscale0" accept`,
				"ip6 saddr fe80::/10 udp dport 546 accept",
				"meta l4proto { icmp, ipv6-icmp } accept",
				"hook forward priority filter; policy drop;",
				"hook output priority filter; policy accept;",
			}},
			{"/etc/sysctl.d/99-fairtail.conf", []string{
				"rp_filter = 2",
				"tcp_syncookies = 1",
				"accept_redirects = 0",
				"accept_source_route = 0",
			}},
			{"/etc/apt/apt.conf.d/50unattended-upgrades-fairtail", []string{
				`APT::Periodic::Update-Package-Lists "1";`,
				`APT::Periodic::Unattended-Upgrade "1";`,
				"#clear Unattended-Upgrade::Allowed-Origins;",
				"label=Debian-Security",
				"origin=Ubuntu,archive=${distro_codename}-security",
				`Automatic-Reboot "false";`,
			}},
			{"/etc/systemd/resolved.conf.d/99-fairtail.conf", []string{"[Resolve]", "LLMNR=no", "MulticastDNS=no"}},
		}
		for i, file := range files {
			if file.Path != want[i].path || !strings.HasSuffix(file.Content, "\n") {
				t.Error(file)
			}
			for _, line := range want[i].lines {
				if !strings.Contains(file.Content, line) {
					t.Errorf("%s missing %q", file.Path, line)
				}
			}
		}
		if files[0].Content != strings.Join(want[0].lines, "\n")+"\n" {
			t.Error(files[0])
		}
		firewall := files[2].Content
		if !strings.HasSuffix(firewall, "    include \"/etc/nftables.d/*.nft\"\n}\n") {
			t.Error(firewall)
		}
		if len(ports) == 0 && strings.Contains(firewall, "tcp dport") || len(ports) > 0 && !strings.Contains(firewall, "tcp dport { 80, 443 } accept") {
			t.Error(firewall)
		}
	}
}

func TestACL(t *testing.T) {
	got, err := ACL("tag:web", "group:ops", "group:ops", 0)
	const want = `{
  "tagOwners": {
    "tag:web": ["group:ops"]
  },
  "grants": [
    {"src": ["group:ops"], "dst": ["tag:web"], "ip": ["tcp:22"]}
  ],
  "tests": [
    {"src": "group:ops", "accept": ["tag:web:22"]}
  ]
}
`
	if err != nil || !json.Valid([]byte(got)) || got != want {
		t.Fatal(got, err)
	}
}

func TestNoTagNoACL(t *testing.T) {
	if acl, err := ACL("", "group:ops", "group:ops", 22); err != nil || acl != "" {
		t.Fatal(acl, err)
	}
}
