package up

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Fairwarn/fairtail/internal/check"
	"github.com/Fairwarn/fairtail/internal/osprofile"
	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/sshclient"
	"github.com/Fairwarn/fairtail/internal/validate"
)

//go:embed scripts/account.sh
var account string

//go:embed scripts/authorized_keys.sh
var authorizedKeys string

//go:embed scripts/apt.sh
var aptHelper string

//go:embed scripts/packages.sh
var baselineScript string

//go:embed scripts/tailscale.sh
var tailscaleScript string

var (
	packages         = aptHelper + baselineScript
	tailscalePackage = aptHelper + tailscaleScript
)

const defaultPackageTimeout = 5 * time.Minute

func (b *bootstrap) installPackages(ctx context.Context, script string, args ...string) error {
	timeout := b.PackageTimeout
	if timeout == 0 {
		timeout = defaultPackageTimeout
	}
	ctx, cancel := sshclient.WithCommandTimeout(ctx, timeout)
	defer cancel()
	return b.host.run(ctx, append([]string{"sh", "-ec", script, "sh"}, args...)...)
}

func (b *bootstrap) prepare(ctx context.Context) error {
	if err := b.installPackages(ctx, packages); err != nil {
		return fmt.Errorf("install baseline packages: %w", err)
	}
	if err := check.VerifyNFT(b.host.reader(ctx)); err != nil {
		return errors.New(b.diagnostic(err))
	}
	if err := b.host.run(ctx, "sh", "-ec", account, "sh", b.User); err != nil {
		return fmt.Errorf("set up user and authorized keys: %w", err)
	}
	// Never follow paths inside the home directory as root.
	if err := b.host.run(ctx, "runuser", "-u", b.User, "--", "sh", "-ec", authorizedKeys, "sh", b.key); err != nil {
		return fmt.Errorf("install authorized key: %w", err)
	}
	sudoers := render.File{Path: "/etc/sudoers.d/fairtail-" + b.User, Content: b.User + " ALL=(ALL:ALL) NOPASSWD: ALL\n"}
	// sudo ignores names containing a dot. Check before activating the rule.
	tmp := sudoers
	tmp.Path += ".tmp"
	if err := b.host.write(ctx, tmp, 0440); err != nil {
		return err
	}
	if err := b.host.run(ctx, "visudo", "-cf", tmp.Path); err != nil {
		return err
	}
	if err := b.host.run(ctx, "mv", "-fT", tmp.Path, sudoers.Path); err != nil {
		return err
	}
	files, err := render.Base()
	if err != nil {
		return err
	}
	if err := b.host.run(ctx, "mkdir", "-p", "/etc/systemd/resolved.conf.d"); err != nil {
		return fmt.Errorf("create resolved drop-in directory: %w", err)
	}
	for _, file := range files {
		if err := b.host.write(ctx, file, 0644); err != nil {
			return err
		}
	}
	const resolved = "systemd-resolved.service"
	state, err := osprofile.ActiveState(b.host.reader(ctx), resolved)
	if err != nil {
		return fmt.Errorf("check %s: %w", resolved, err)
	}
	if state == "active" {
		// A reload can leave existing LLMNR sockets open.
		if err := b.host.run(ctx, "systemctl", "restart", resolved); err != nil {
			return fmt.Errorf("restart %s: %w", resolved, err)
		}
	}
	if err := b.host.run(ctx, "sysctl", "-p", "/etc/sysctl.d/99-fairtail.conf"); err != nil {
		return err
	}
	return b.host.run(ctx, "systemctl", "enable", "--now", "apt-daily.timer", "apt-daily-upgrade.timer")
}

func (b *bootstrap) join(ctx context.Context) error {
	suite := map[string]string{"12": "bookworm", "13": "trixie", "24.04": "noble"}[b.profile.Version]
	if err := b.installPackages(ctx, tailscalePackage, b.profile.ID, suite); err != nil {
		return fmt.Errorf("install Tailscale from its signed repository: %w", err)
	}
	if err := b.host.run(ctx, "systemctl", "enable", "--now", "tailscaled.service"); err != nil {
		return err
	}
	if err := b.authenticate(ctx); err != nil {
		return err
	}
	ip, err := b.host.read(ctx, "tailscale", "ip", "-4")
	if err != nil {
		return err
	}
	b.config.IP = strings.TrimSpace(ip)
	return validate.TailscaleIP(b.config.IP)
}

const secretPath = "/run/fairtail-ts.authkey"

func (b *bootstrap) authenticate(ctx context.Context) (err error) {
	if b.secret == "" {
		return b.browserLogin(ctx)
	}
	// If both connections are lost, the host still removes the key. The
	// fixed unit name also prevents overlapping writes to the same path.
	if err := b.host.run(ctx, "systemd-run", "--unit=fairtail-auth-cleanup",
		"--on-active=3min", "--timer-property=AccuracySec=1s", "--timer-property=RemainAfterElapse=no",
		"/usr/bin/rm", "-f", "--", secretPath); err != nil {
		return errors.New("cannot schedule fallback deletion of temporary Tailscale key")
	}
	wrote := false
	defer func() {
		err = errors.Join(err, b.removeKey(context.WithoutCancel(ctx), wrote))
	}()
	if b.host.runner.WriteSecretFile(ctx, secretPath, []byte(b.secret), 0600, b.host.sudo) != nil {
		return errors.New("could not install temporary Tailscale key")
	}
	wrote = true
	args := []string{"tailscale", "up", "--auth-key=file:" + secretPath}
	if b.Tag != "" {
		args = append(args, "--advertise-tags="+b.Tag)
	}
	if err := b.host.run(ctx, args...); err != nil {
		return errors.New("tailscale up failed")
	}
	return nil
}

// An interrupted write may already have renamed the file. Redial immediately
// in that case. Give each removal attempt its own cancellation deadline.
func (b *bootstrap) removeKey(ctx context.Context, wrote bool) error {
	remove := func(r remote) bool {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if r.run(ctx, "rm", "-f", "--", secretPath) != nil {
			return false
		}
		// If the fallback already fired its transient timer is gone.
		_ = r.run(ctx, "systemctl", "stop", "fairtail-auth-cleanup.timer")
		return true
	}
	if wrote && remove(b.host) {
		return nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := b.dial(dialCtx, b.SSH)
	if err == nil {
		defer closeRunner(r)
		if remove(remote{runner: r, sudo: b.host.sudo}) {
			return nil
		}
	}
	if !wrote && remove(b.host) {
		return nil
	}
	return errors.New("cannot confirm deletion of " + secretPath + ". Check the server's fallback cleanup timer")
}
