// Package validate checks untrusted command inputs before rendering.
package validate

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	authKeyEnv = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	username   = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	tag        = regexp.MustCompile(`^tag:[a-z0-9][a-z0-9-]{0,62}$`)
	principal  = regexp.MustCompile(`^(group:[a-zA-Z0-9][a-zA-Z0-9._-]*|[a-zA-Z0-9_][a-zA-Z0-9._+-]*@[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*)$`)
	tailnet    = netip.MustParsePrefix("100.64.0.0/10")
)

func AuthKeyEnv(name string) error {
	if !authKeyEnv.MatchString(name) {
		return errors.New("--auth-key-env requires a valid environment variable name")
	}
	return nil
}

func Username(s string) error {
	if s == "root" || !username.MatchString(s) {
		return errors.New("--user must be a valid non-root username")
	}
	return nil
}

func Tag(s string) error {
	if s != "" && !tag.MatchString(s) {
		return errors.New("--tag must be tag: followed by a lowercase tag name")
	}
	return nil
}

func Admin(s string) error {
	if s != "autogroup:admin" && !principal.MatchString(s) {
		return errors.New("--admin must be autogroup:admin, group:name or a user email")
	}
	return nil
}

func TestSource(s string) error {
	if !principal.MatchString(s) {
		return errors.New("--test-src must be group:name or a user email and is required for an autogroup admin")
	}
	return nil
}

func TailscaleIP(s string) error {
	ip, err := netip.ParseAddr(s)
	if err != nil || !tailnet.Contains(ip) {
		return errors.New("--tailscale-ip must be an IPv4 address in 100.64.0.0/10")
	}
	return nil
}

func Ports(values []string) ([]int, error) {
	var ports []int
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			n, err := strconv.ParseUint(part, 10, 16)
			if err != nil || n == 0 || n == 22 {
				return nil, errors.New("--allow-public-tcp requires ports 1 to 65535 excluding 22")
			}
			ports = append(ports, int(n))
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

// PublicKey accepts one bare OpenSSH public key, with an optional comment.
func PublicKey(value string) error {
	_, err := LoadPublicKey(value)
	return err
}

// LoadPublicKey returns the validated key without comments. Read the file
// only once so installation always uses the bytes that passed validation.
func LoadPublicKey(value string) (string, error) {
	const maxKeySize = 16 << 10
	invalid := errors.New("--pubkey must be a file or a single SSH public key")
	data := []byte(value)
	if !strings.ContainsAny(value, "\r\n") {
		if info, err := os.Stat(value); err == nil {
			if !info.Mode().IsRegular() || info.Size() > maxKeySize {
				return "", invalid
			}
			file, err := os.Open(value)
			if err != nil {
				return "", invalid
			}
			defer file.Close()
			data, err = io.ReadAll(io.LimitReader(file, maxKeySize+1))
			if err != nil {
				return "", invalid
			}
		}
	}
	if bytes.HasSuffix(data, []byte("\n")) {
		data = data[:len(data)-1]
		data = bytes.TrimSuffix(data, []byte("\r"))
	}
	if len(data) > maxKeySize || bytes.ContainsAny(data, "\r\n\x00") {
		return "", invalid
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(options) != 0 || len(rest) != 0 || string(bytes.Fields(data)[0]) != key.Type() {
		return "", invalid
	}
	if _, ok := key.(*ssh.Certificate); ok {
		return "", errors.New("--pubkey must be a public key without an OpenSSH certificate")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), nil
}
