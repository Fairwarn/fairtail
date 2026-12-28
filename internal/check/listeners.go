package check

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Fairwarn/fairtail/internal/osprofile"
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
	return ip.Unmap(), int(n), err == nil && (!bracketed || ip.Is6())
}

// ss lists each process holding the socket. Only a single, identified
// owner qualifies for a UDP exception, even if a second name looks safe.
var owners = regexp.MustCompile(`^users:\(\("[^"\r\n]+",pid=[1-9][0-9]*,fd=[0-9]+\)(,\("[^"\r\n]+",pid=[1-9][0-9]*,fd=[0-9]+\))*\)$`)
var owner = regexp.MustCompile(`^users:\(\("([^"]+)",pid=([1-9][0-9]*),fd=[0-9]+\)\)$`)

func udpException(process string, port int, read osprofile.Read) (string, error) {
	match := owner.FindStringSubmatch(process)
	if match == nil {
		return "", nil
	}
	name, pid := match[1], match[2]
	var paths []string
	switch name {
	case "tailscaled":
		paths = []string{"/usr/sbin/tailscaled", "/usr/bin/tailscaled"}
	case "dhclient", "dhcpcd", "systemd-networkd", "systemd-network":
		if port != 68 && port != 546 {
			return "", nil
		}
		// Linux can truncate the process name to 15 bytes.
		if strings.HasPrefix(name, "systemd-network") {
			name = "systemd-networkd"
			paths = []string{"/usr/lib/systemd/systemd-networkd", "/lib/systemd/systemd-networkd"}
		} else {
			paths = []string{"/usr/sbin/" + name, "/sbin/" + name}
		}
	default:
		return "", nil
	}
	// A process can change its name. Check the executable as well.
	exe, err := read("readlink", "/proc/"+pid+"/exe")
	if err != nil {
		return "", err
	}
	// The running executable can outlive its directory entry during an upgrade.
	exe = strings.TrimSuffix(strings.TrimSuffix(exe, "\n"), " (deleted)")
	if !slices.Contains(paths, exe) {
		return "", nil
	}
	return name, nil
}

func listeners(output string, ips addresses, allowed []int, read osprofile.Read) (string, error) {
	var unexpected, exceptions []string
	var count int
	const header = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port"
	for index, line := range strings.Split(strings.TrimSpace(output), "\n") {
		f := strings.Fields(line)
		if index == 0 {
			if h := strings.Join(f, " "); h == header || h == header+" Process" || h == header+"Process" {
				continue
			}
		}
		bad := fmt.Errorf("malformed ss line %d: %q", index+1, line)
		if len(f) < 6 || !(f[0] == "tcp" && f[1] == "LISTEN" || f[0] == "udp" && f[1] == "UNCONN") {
			return "", bad
		}
		process := strings.Join(f[6:], " ")
		if process != "" && !owners.MatchString(process) {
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
		if f[0] == "udp" {
			name, err := udpException(process, port, read)
			if err != nil {
				return "", fmt.Errorf("verify UDP %s: %w", f[4], err)
			}
			if name != "" {
				exceptions = append(exceptions, name+" "+f[4])
				continue
			}
		}
		unexpected = append(unexpected, f[0]+" "+f[4])
	}
	if count == 0 {
		return "", errors.New("malformed ss output: no listener rows")
	}
	detail := fmt.Sprintf("%d TCP/UDP listeners, allowed public TCP %v", count, allowed)
	if len(exceptions) > 0 {
		slices.Sort(exceptions)
		detail += ", verified UDP exceptions: " + strings.Join(exceptions, ", ")
	}
	if len(unexpected) > 0 {
		slices.Sort(unexpected)
		return "", fmt.Errorf("unexpected listeners: %s (%s)", strings.Join(unexpected, ", "), detail)
	}
	return detail, nil
}

func (ips addresses) sshAddress(endpoint string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(endpoint)
	ip := ap.Addr().Unmap()
	return ip, err == nil && ap.Port() != 0 && !ip.IsUnspecified() && (ip.String() == "127.0.0.1" || ip == netip.IPv6Loopback() || ips[ip])
}
