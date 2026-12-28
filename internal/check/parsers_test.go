package check

import (
	"net/netip"
	"strings"
	"testing"
)

const link = `[{"ifname":"tailscale0","addr_info":[{"local":"100.64.0.12"},{"local":"2001:db8::12"}]}]`
const sockets = `Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
tcp LISTEN 0 128 100.64.0.12%tailscale0:22 0.0.0.0:*
tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*
tcp LISTEN 0 128 [::1]:22 [::]:*
udp UNCONN 0 0 [2001:db8::12]%tailscale0:123 [::]:*
`

const config = `port 22
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
authenticationmethods publickey
listenaddress 100.64.0.12:22
listenaddress 127.0.0.1:22
listenaddress [::1]:22
`

const ruleset = `table inet fairtail {
 chain input {
   type filter hook input priority filter; policy drop;
   meta l4proto { icmp, ipv6-icmp } accept
   tcp dport { 80, 443 } accept comment "public } #"
 }
 chain forward { type filter hook forward priority 0; policy drop; }
 chain output { type filter hook output priority filter; policy accept; }
}`

func TestTailscaleIPs(t *testing.T) {
	ips, err := tailscaleIPs(link)
	if err != nil || len(ips) != 2 || !ips[netip.MustParseAddr("100.64.0.12")] || !ips[netip.MustParseAddr("2001:db8::12")] {
		t.Fatalf("%v %v", ips, err)
	}
	for _, s := range []string{
		"",
		"[]", `[{"ifname":"tailscale0"}]`, strings.ReplaceAll(link, "tailscale0",
			"eth0"), strings.ReplaceAll(link, "100.64.0.12",
			"0.0.0.0"), strings.ReplaceAll(link, "100.64.0.12",
			"broken"),
	} {
		if _, err := tailscaleIPs(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestListeners(t *testing.T) {
	ips, _ := tailscaleIPs(link)
	web := sockets + "tcp LISTEN 0 128 *:443 *:*\ntcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\n"
	allowed := []int{80, 443}
	for _, tc := range []struct {
		output  string
		ports   []int
		failure string
	}{
		{sockets, nil, ""},
		{web, allowed, ""},
		{web, nil, "*:443"},
		{web + "tcp LISTEN 0 128 [::]:8080 [::]:*", allowed, "8080"},
		{sockets + "tcp LISTEN 0 128 [::]:22 [::]:*", allowed, "[::]:22"},
		{sockets + "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*", []int{5353}, "udp 0.0.0.0:5353"},
		{sockets + "tcp LISTEN 0 128 100.64.0.13%tailscale0:22 *:*", nil, "100.64.0.13"},
		{sockets + "tcp LISTEN 0 128 192.0.2.1:22 *:*", nil, "192.0.2.1"},
		{sockets + "tcp LISTEN 0 128 *%tailscale0:22 *:*", nil, "*%tailscale0"},
	} {
		_, err := listeners(tc.output, ips, tc.ports)
		if (err == nil) != (tc.failure == "") || err != nil && !strings.Contains(err.Error(), tc.failure) {
			t.Errorf("expected %q, got %v", tc.failure, err)
		}
	}
}

func TestMalformedSS(t *testing.T) {
	for _, s := range []string{
		"",
		"garbage",
		"Netid State",
		"udp UNCONN",
		"tcp LISTEN 0 1 127.0.0.1:22",
		"tcp LISTEN x 1 *:443 *:*",
		"tcp ESTAB 0 1 *:443 *:*",
		"tcp LISTEN 0 1 broken:443 *:*",
		"tcp LISTEN 0 1 [*]:443 *:*",
		"tcp LISTEN 0 1 127.0.0.1%:443 *:*",
		"tcp LISTEN 0 1 [::443 *:*",
		"tcp LISTEN 0 1 *:443 bad",
		"udp UNCONN 0 0 127.0.0.1:70000 *:*",
		"tcp LISTEN 0 1 127.0.0.1:* *:*",
		"tcp LISTEN 0 1 *:443 *:* extra",
	} {
		for _, input := range []string{s, sockets + s + "\ntcp LISTEN 0 1 *:443 *:*"} {
			if _, err := listeners(input, nil, []int{443}); err == nil || !strings.Contains(err.Error(), "malformed ss") {
				t.Errorf("%q: %v", input, err)
			}
		}
	}
}

func TestSSHConfig(t *testing.T) {
	ips, _ := tailscaleIPs(link)
	if _, err := sshConfig(config, ips); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(config), "\n")[1:5] {
		if _, err := sshConfig(strings.ReplaceAll(config, line, ""), ips); err == nil {
			t.Errorf("missing %q", line)
		}
	}
	for _, line := range []string{
		"permitrootlogin prohibit-password",
		"passwordauthentication yes",
		"kbdinteractiveauthentication yes",
		"authenticationmethods",
		"authenticationmethods any",
		"authenticationmethods publickey,password",
		"authenticationmethods publickey password",
		"authenticationmethods publickey hostbased",
		"listenaddress 0.0.0.0:22",
		"listenaddress [::]:22",
		"listenaddress 127.0.0.53:22",
		"listenaddress 100.64.0.13:22",
		"listenaddress *:22",
	} {
		if _, err := sshConfig(config+line, ips); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
	if _, err := sshConfig(strings.Split(config, "listenaddress")[0], ips); err == nil {
		t.Error("accepted missing ListenAddress")
	}
}

func TestSocketListeners(t *testing.T) {
	ips, _ := tailscaleIPs(link)
	safe := "127.0.0.1:22 (Stream)\n100.64.0.12:22 (Stream)"
	if _, err := socketListeners(safe, ips); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", "22 (Stream)", safe + " 0.0.0.0:22 (Stream)", "[::]:22 (Stream)", "[::1]:22 (Datagram)", "127.0.0.1:22"} {
		if _, err := socketListeners(s, ips); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestFirewallPolicy(t *testing.T) {
	if err := firewallPolicy(ruleset); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"", strings.ReplaceAll(ruleset, "inet", "ip"),
		strings.Replace(ruleset, "chain input", "flags dormant; chain input", 1),
		strings.Replace(ruleset, "policy drop", "policy accept", 1),
		strings.ReplaceAll(ruleset, "priority 0; policy drop", "priority 0; policy accept"),
		strings.ReplaceAll(ruleset, "hook input", "hook output"),
		strings.ReplaceAll(ruleset, "chain forward", "chain other"),
		strings.ReplaceAll(ruleset, "chain forward", "} table inet other { chain forward"),
		strings.ReplaceAll(ruleset, "policy drop;", `policy accept; comment "policy drop;"`),
		"# " + strings.ReplaceAll(ruleset, "\n", " "), strings.TrimSuffix(ruleset, "}"),
	} {
		if err := firewallPolicy(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
