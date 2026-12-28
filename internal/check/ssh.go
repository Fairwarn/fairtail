package check

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

func sshConfig(output string, ips addresses) (string, error) {
	required := []string{"permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "authenticationmethods", "listenaddress"}
	seen := make(map[string]bool)
	var binds []string
	for line := range strings.SplitSeq(output, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !slices.Contains(required, f[0]) {
			continue
		}
		if len(f) < 2 {
			return "", fmt.Errorf("missing value for %s", f[0])
		}
		switch f[0] {
		case "listenaddress":
			if len(f) != 2 || !ips.sshAddress(f[1]) {
				return "", fmt.Errorf("unsafe listenaddress %q", line)
			}
			binds = append(binds, f[1])
		case "authenticationmethods":
			// Space-separated alternatives each permit an independent login.
			for _, alternative := range f[1:] {
				methods := strings.Split(alternative, ",")
				if !slices.Contains(methods, "publickey") || slices.Contains(methods, "password") || slices.Contains(methods, "") {
					return "", fmt.Errorf("unsafe authenticationmethods %q", alternative)
				}
			}
		default:
			if len(f) != 2 || f[1] != "no" {
				return "", fmt.Errorf("expected %s no, got %q", f[0], line)
			}
		}
		seen[f[0]] = true
	}
	for _, key := range required {
		if !seen[key] {
			return "", fmt.Errorf("missing %s in sshd -T", key)
		}
	}
	slices.Sort(binds)
	return "public key required, ListenAddress " + strings.Join(binds, ", "), nil
}

// systemctl show exposes the effective ListenStream entries, including
// generated settings and resets, as address/type pairs.
func socketListeners(output string, ips addresses) (string, error) {
	f := strings.Fields(output)
	if len(f) == 0 || len(f)%2 != 0 {
		return "", errors.New("cannot read ssh.socket ListenStream addresses")
	}
	var binds []string
	for i := 0; i < len(f); i += 2 {
		if f[i+1] != "(Stream)" || !ips.sshAddress(f[i]) {
			return "", fmt.Errorf("unsafe ssh.socket ListenStream %q", f[i])
		}
		binds = append(binds, f[i])
	}
	slices.Sort(binds)
	return "ListenStream " + strings.Join(binds, ", "), nil
}
