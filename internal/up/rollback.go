package up

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Fairwarn/fairtail/internal/render"
)

//go:embed scripts/snapshot.sh
var snapshot string

//go:embed scripts/restore.sh
var restore string

const rollbackDir = "/run/fairtail-rollback"

// A failed restore leaves its snapshots in place. Never discard them
// automatically or recommend moving them while a rollback is in flight.
const rollbackState = `timer=$(systemctl show --property=ActiveState --value fairtail-rollback.timer)
service=$(systemctl show --property=ActiveState --value fairtail-rollback.service)
case "$timer:$service" in
    inactive:inactive|inactive:failed)
        if [ "$service" = failed ] || [ -e /run/fairtail-rollback ] || [ -L /run/fairtail-rollback ]; then
            echo stale
        else
            echo clear
        fi ;;
    *) echo busy ;;
esac`

func (b *bootstrap) checkRollback(ctx context.Context) error {
	state, err := b.host.read(ctx, "sh", "-ec", rollbackState)
	if err != nil {
		return fmt.Errorf("inspect fairtail-rollback.timer and fairtail-rollback.service: %w", err)
	}
	switch strings.TrimSpace(state) {
	case "clear":
		return nil
	case "stale":
		return errors.New("previous rollback needs attention. Inspect journalctl -u fairtail-rollback.service and /run/fairtail-rollback. " +
			"Verify SSH and firewall recovery and confirm the timer is inactive before moving any leftover directory aside. " +
			"If the service failed, run systemctl reset-failed fairtail-rollback.service before retrying")
	default:
		return errors.New("check systemctl status fairtail-rollback.timer fairtail-rollback.service and wait for any active rollback to finish before retrying")
	}
}

func (b *bootstrap) arm(ctx context.Context) error {
	// Bind guarded requests to this run, even if a second bootstrap
	// starts while the first laptop is asleep.
	b.stage = rollbackDir + "/" + rand.Text()
	mode, err := b.host.read(ctx, "sh", "-ec", snapshot, "sh", b.stage)
	if err != nil {
		if stateErr := b.checkRollback(ctx); stateErr != nil {
			return stateErr
		}
		return fmt.Errorf("snapshot SSH and firewall in %s: %w", rollbackDir, err)
	}
	switch strings.TrimSpace(mode) {
	case "socket":
		b.socket = true
	case "service":
	default:
		return errors.New("unknown SSH activation state")
	}
	script := render.File{Path: rollbackDir + "/restore.sh", Content: restore}
	if err := b.host.write(ctx, script, 0700); err != nil {
		return err
	}
	delay := fmt.Sprintf("%ds", b.Rollback/time.Second)
	if b.Rollback%time.Second != 0 {
		delay = fmt.Sprintf("%dus", b.Rollback.Microseconds())
	}
	// /run can be mounted noexec. Let the shell read the script as data.
	if err := b.host.run(ctx, "systemd-run", "--unit=fairtail-rollback", "--on-active="+delay,
		"--timer-property=AccuracySec=1s", "--timer-property=RemainAfterElapse=no", "/bin/sh", script.Path); err != nil {
		return fmt.Errorf("arm rollback: %w", err)
	}
	if err := b.host.run(ctx, "systemctl", "is-active", "--quiet", "fairtail-rollback.timer"); err != nil {
		return errors.New("cannot confirm rollback timer is active, stopping before lockdown")
	}
	return nil
}

// Stage writes outside /etc. Serialize each live change with restore.sh
// and check the timer under the lock. A suspended laptop must never resume
// lockdown after rollback has started. Bound lock time even if SSH stalls.
const guarded = `cd /run/fairtail-rollback
test -d "$1"
shift
test ! -e restoring
test "$(systemctl show --property=SubState --value fairtail-rollback.timer)" = waiting
exec "$@"`

func (r remote) guarded(ctx context.Context, stage string, args ...string) error {
	cmd := []string{"flock", "-o", rollbackDir + "/.", "timeout", "-k", "1s", "10s", "sh", "-ec", guarded, "sh", stage}
	if err := r.run(ctx, append(cmd, args...)...); err != nil {
		return fmt.Errorf("rollback timer expired or %s failed", strings.Join(args, " "))
	}
	return nil
}

const activate = `mkdir -p -- "${2%/*}"
tmp=$(mktemp -- "$2.XXXXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
install -m 0644 "$1" "$tmp"
mv -fT -- "$tmp" "$2"`

const prepareDropIns = `[ -d "$1" ] || install -d -m 0755 -o root -g root "$1"
tmp=$(mktemp -- "$1/.fairtail.XXXXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
cat >"$tmp" <<'EOF'
# Fairtail manages this file. Put custom rules in a separate file such as 10-local.nft.
# Each .nft file loads inside table inet fairtail. For example:
# chain input {
#     ip saddr 192.0.2.1 drop
# }
# fairtail check still requires default-deny input and forward policies
# and checks public listeners against the declared ports.
EOF
chmod 0644 "$tmp"
mv -fT -- "$tmp" "$1/00-fairtail-readme.nft"`

func (b *bootstrap) lockdown(ctx context.Context) error {
	files, err := render.Lockdown(b.config)
	if err != nil {
		return b.rollbackError(err)
	}
	for _, file := range files {
		if file.Path == "/etc/nftables.conf" {
			if err := b.host.guarded(ctx, b.stage, "sh", "-ec", prepareDropIns, "sh", "/etc/nftables.d"); err != nil {
				return b.rollbackError(fmt.Errorf("prepare /etc/nftables.d: %w", err))
			}
		}
		staged := render.File{Path: b.stage + "/new-" + path.Base(file.Path), Content: file.Content}
		if err := b.host.write(ctx, staged, 0600); err != nil {
			return b.rollbackError(err)
		}
		if err := b.host.guarded(ctx, b.stage, "sh", "-ec", activate, "sh", staged.Path, file.Path); err != nil {
			return b.rollbackError(fmt.Errorf("cannot activate %s", file.Path))
		}
		switch file.Path {
		case "/etc/ssh/sshd_config.d/00-fairtail.conf":
			err = b.host.run(ctx, "/usr/sbin/sshd", "-t")
		case "/etc/systemd/system/ssh.service.d/wait-for-tailscale.conf":
			err = b.host.guarded(ctx, b.stage, "systemctl", "daemon-reload")
		case "/etc/nftables.conf":
			err = b.host.run(ctx, "/usr/sbin/nft", "-c", "-f", file.Path)
		}
		if err != nil {
			return b.rollbackError(err)
		}
	}
	commands := [][]string{
		{"/usr/sbin/nft", "-f", "/etc/nftables.conf"},
		{"systemctl", "enable", "nftables.service"},
	}
	action := "reload-or-restart"
	if b.socket {
		commands = append(commands, []string{"systemctl", "disable", "--now", "ssh.socket"})
		action = "restart"
	}
	commands = append(commands, []string{"systemctl", "enable", "ssh.service"}, []string{"systemctl", action, "ssh.service"})
	for _, argv := range commands {
		if err := b.host.guarded(ctx, b.stage, argv...); err != nil {
			return b.rollbackError(err)
		}
	}
	return nil
}

const stopTimer = `systemctl stop fairtail-rollback.timer
# Stopped transient units can already have been unloaded.
systemctl reset-failed fairtail-rollback.service fairtail-rollback.timer || :
rm -rf -- /run/fairtail-rollback`

func (b *bootstrap) disarm(ctx context.Context, r remote) error {
	if err := r.guarded(ctx, b.stage, "sh", "-ec", stopTimer); err != nil {
		return errors.New("verification passed but rollback disarm was not confirmed, check fairtail-rollback.timer and SSH access")
	}
	return nil
}
