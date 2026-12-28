package check

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Fairwarn/fairtail/internal/validate"
)

func sshConfig(output string, ips addresses) (string, error) {
	required := []string{"permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "authenticationmethods", "listenaddress"}
	seen := make(map[string]bool)
	var binds []string
	var tailnet bool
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
			ip, ok := ips.sshAddress(f[1])
			if len(f) != 2 || !ok {
				return "", fmt.Errorf("unsafe listenaddress %q", line)
			}
			tailnet = tailnet || (ip.Is4() && ips[ip])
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
	if !tailnet {
		return "", errors.New("missing tailscale0 IPv4 ListenAddress")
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
		if _, ok := ips.sshAddress(f[i]); f[i+1] != "(Stream)" || !ok {
			return "", fmt.Errorf("unsafe ssh.socket ListenStream %q", f[i])
		}
		binds = append(binds, f[i])
	}
	slices.Sort(binds)
	return "ListenStream " + strings.Join(binds, ", "), nil
}

func (a audit) ssh() (string, error) {
	detail, err := a.sshd("")
	_, rootErr := a.sshd("user=root,host=localhost,addr=127.0.0.1")
	err = errors.Join(err, rootErr, a.loginConfig(), a.matchBlocks(), a.ipErr, a.unitErr)
	if a.unit == a.profile.SSHSocket {
		listen, socketErr := a.read("systemctl", "show", "--property=Listen", "--value", a.unit)
		if socketErr == nil {
			_, socketErr = socketListeners(listen, a.ips)
		}
		err = errors.Join(err, a.socketError(), socketErr)
	}
	return detail, err
}

func (a audit) socketError() error {
	return fmt.Errorf("%s is active, disable it and enable %s with the Tailscale startup drop-in", a.profile.SSHSocket, a.profile.SSHService)
}

func (a audit) sshd(connection string) (string, error) {
	args := []string{"/usr/sbin/sshd", "-T"}
	if connection != "" {
		args = append(args, "-C", connection)
	}
	out, err := a.privileged(args...)
	if err != nil {
		return "", err
	}
	detail, err := sshConfig(out, a.ips)
	if err != nil && connection != "" {
		return "", fmt.Errorf("sshd -T -C %s: %w", connection, err)
	}
	return detail, err
}

func (a audit) loginConfig() error {
	user := a.opts.LoginUser
	if user != "root" && validate.Username(user) != nil {
		return errors.New("invalid SSH login user")
	}
	var ip netip.Addr
	for addr := range a.ips {
		if addr.Is4() && (!ip.IsValid() || addr.Less(ip)) {
			ip = addr
		}
	}
	if !ip.IsValid() {
		return errors.New("no tailscale0 IPv4 address for SSH login check")
	}
	_, err := a.sshd("user=" + user + ",host=localhost,addr=" + ip.String())
	return err
}

// Two connection contexts cannot cover arbitrary Match criteria. Reject
// conditional settings in the main file and every packaged drop-in.
var matchDirective = regexp.MustCompile(`(?im)^[ \t]*match([ \t=\r]|$)`)

func (a audit) matchBlocks() error {
	const dir = "/etc/ssh/sshd_config.d"
	names, err := a.read("find", dir, "-maxdepth", "1", "-name", "*.conf", "-print0")
	if err != nil {
		return err
	}
	files := []string{"/etc/ssh/sshd_config"}
	if names != "" {
		if !strings.HasSuffix(names, "\x00") {
			return errors.New("incomplete SSH drop-in listing")
		}
		for name := range strings.SplitSeq(strings.TrimSuffix(names, "\x00"), "\x00") {
			if path.Dir(name) != dir || !strings.HasSuffix(name, ".conf") {
				return fmt.Errorf("invalid SSH drop-in %q", name)
			}
			files = append(files, name)
		}
	}
	slices.Sort(files)
	for _, file := range files {
		text, err := a.readConfig(file)
		if err != nil {
			return err
		}
		if matchDirective.MatchString(text) {
			return fmt.Errorf("unsupported Match block in %q", file)
		}
	}
	return nil
}

func (a audit) boot() (string, error) {
	unitErr := a.unitErr
	if a.unit == a.profile.SSHSocket {
		unitErr = a.socketError()
	}
	filename := "/etc/systemd/system/" + a.profile.SSHService + ".d/wait-for-tailscale.conf"
	contents, err := a.read("cat", filename)
	if err == nil && !bootOrdering(contents) {
		err = fmt.Errorf("%s requires After=tailscaled.service and ExecStartPre waiting for tailscale0", filename)
	}
	return filename, errors.Join(unitErr, err)
}

func bootOrdering(contents string) bool {
	var section string
	var after, pre bool
	for line := range strings.SplitSeq(contents, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, "#")
		value = strings.TrimSpace(value)
		switch section + "." + strings.TrimSpace(key) {
		case "[Unit].After":
			after = value != "" && (after || slices.Contains(strings.Fields(value), "tailscaled.service"))
		case "[Service].ExecStartPre":
			pre = value != "" && (pre || slices.Contains(strings.Fields(value), "tailscale0"))
		}
	}
	return after && pre
}
