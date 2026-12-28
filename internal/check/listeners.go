package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type addresses map[netip.Addr]bool

func tailscaleIPs(output string) (addresses, error) {
	var links []struct {
		Name  string `json:"ifname"`
		Addrs []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(output), &links); err != nil || len(links) != 1 || links[0].Name != "tailscale0" {
		return nil, errors.New("cannot parse tailscale0 addresses")
	}
	ips := make(addresses)
	for _, addr := range links[0].Addrs {
		ip, err := netip.ParseAddr(addr.Local)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			return nil, fmt.Errorf("invalid tailscale0 address %q", addr.Local)
		}
		ips[ip] = true
	}
	if len(ips) == 0 {
		return nil, errors.New("tailscale0 has no addresses")
	}
	return ips, nil
}

var device = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

// ss can put the device after the closing bracket on IPv6 endpoints.
// A wildcard or device name alone never proves that an IP is on tailscale0.
func ssEndpoint(s string, peer bool) (netip.Addr, int, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 1 {
		return netip.Addr{}, 0, false
	}
	addr, port := s[:i], s[i+1:]
	n, err := strconv.ParseUint(port, 10, 16)
	if (err != nil || n == 0) && !(peer && port == "*") {
		return netip.Addr{}, 0, false
	}
	bracketed := strings.HasPrefix(addr, "[")
	if bracketed {
		end := strings.IndexByte(addr, ']')
		if end < 0 || (end+1 < len(addr) && addr[end+1] != '%') {
			return netip.Addr{}, 0, false
		}
		addr = addr[1:end] + addr[end+1:]
	}
	host, dev, bound := strings.Cut(addr, "%")
	if bound && !device.MatchString(dev) {
		return netip.Addr{}, 0, false
	}
	if host == "*" && !bracketed {
		return netip.Addr{}, int(n), true
	}
	ip, err := netip.ParseAddr(host)
	return ip, int(n), err == nil && (!bracketed || ip.Is6())
}

func listeners(output string, ips addresses, allowed []int) (string, error) {
	var unexpected []string
	var count int
	const header = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port"
	for index, line := range strings.Split(strings.TrimSpace(output), "\n") {
		f := strings.Fields(line)
		if index == 0 {
			if h := strings.Join(f, " "); h == header || h == header+" Process" {
				continue
			}
		}
		bad := fmt.Errorf("malformed ss line %d: %q", index+1, line)
		if len(f) != 6 || !(f[0] == "tcp" && f[1] == "LISTEN" || f[0] == "udp" && f[1] == "UNCONN") {
			return "", bad
		}
		for _, q := range f[2:4] {
			if _, err := strconv.ParseUint(q, 10, 64); err != nil {
				return "", bad
			}
		}
		ip, port, ok := ssEndpoint(f[4], false)
		_, _, peerOK := ssEndpoint(f[5], true)
		if !ok || !peerOK {
			return "", bad
		}
		count++
		if ip.IsLoopback() || ips[ip] || f[0] == "tcp" && slices.Contains(allowed, port) {
			continue
		}
		unexpected = append(unexpected, f[0]+" "+f[4])
	}
	if len(unexpected) > 0 {
		slices.Sort(unexpected)
		return "", fmt.Errorf("unexpected listeners: %s", strings.Join(unexpected, ", "))
	}
	return fmt.Sprintf("%d TCP/UDP listeners, allowed public TCP %v", count, allowed), nil
}

func (ips addresses) sshAddress(endpoint string) bool {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && !ip.IsUnspecified() && (ip.String() == "127.0.0.1" || ip == netip.IPv6Loopback() || ips[ip])
}
