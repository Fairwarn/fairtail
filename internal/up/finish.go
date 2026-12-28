package up

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var unsafeAlias = regexp.MustCompile(`[^A-Za-z0-9.-]+`)
var simplePath = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)

func (b *bootstrap) finish() error {
	alias := strings.Trim(unsafeAlias.ReplaceAllString(b.SSH.Host, "-"), ".-")
	if alias == "" {
		alias = "fairtail"
	}
	cmd := "ssh"
	block := fmt.Sprintf("Host %s\n    HostName %s\n    User %s\n", alias, b.config.IP, b.User)
	if port := b.SSH.Port; port != 0 && port != 22 {
		cmd += fmt.Sprintf(" -p %d", port)
		block += fmt.Sprintf("    Port %d\n", port)
	}
	if id := b.tailSSH.IdentityFile; id != "" {
		home, _ := os.UserHomeDir()
		arg, config := id, id
		if !simplePath.MatchString(id) {
			arg = "'" + strings.ReplaceAll(id, "'", "'\\''") + "'"
			config = fmt.Sprintf("%q", strings.ReplaceAll(id, "%", "%%"))
		}
		if id != filepath.Join(home, ".ssh", "id_ed25519") && id != filepath.Join(home, ".ssh", "id_rsa") {
			cmd += " -i " + arg
		}
		block += "    IdentityFile " + config + "\n"
	}
	_, err := fmt.Fprintf(b.out, "%s %s@%s\n\n# ~/.ssh/config\n%s\n", cmd, b.User, b.config.IP, block)
	return err
}
