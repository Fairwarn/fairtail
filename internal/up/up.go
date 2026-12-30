// Package up bootstraps a host and proves fresh SSH access before and
// after restricting its listeners and firewall.
package up

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Fairwarn/fairtail/internal/check"
	"github.com/Fairwarn/fairtail/internal/osprofile"
	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/sshclient"
	"github.com/Fairwarn/fairtail/internal/ui"
	"github.com/Fairwarn/fairtail/internal/validate"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type Dialer func(context.Context, sshclient.Config) (sshclient.Runner, error)

const DefaultRollback = 75 * time.Second

// ErrUsage distinguishes invalid inputs and initial connection errors from
// bootstrap failures, including either failed proof of access.
var ErrUsage = errors.New("cannot start bootstrap")

type Options struct {
	AuthKeyEnv   string
	AllowBrowser bool
	Confirm      func(browser bool) error
	secret       string

	SSH                                  sshclient.Config
	User, Pubkey, Tag, Admin, TestSource string
	ProofIdentity                        string // Candidate private key for an automatically selected public key.
	AuthKeyFile, TailscaleKnownHosts     string
	AllowPublicTCP                       []string
	Rollback, PackageTimeout             time.Duration
}

type bootstrap struct {
	Options
	dial     Dialer
	host     remote
	tailSSH  sshclient.Config
	profile  osprofile.Profile
	socket   bool
	stage    string
	config   render.Config
	key, acl string
	out      io.Writer
}

func Run(ctx context.Context, opts Options, dial Dialer, out io.Writer) error {
	b := bootstrap{Options: opts, dial: dial, out: out}
	defer func() { closeRunner(b.host.runner) }()
	if b.Rollback == 0 {
		b.Rollback = DefaultRollback
	}
	progress := ui.New(out)
	steps := []struct {
		name string
		run  func(context.Context) error
	}{
		{"Check prerequisites", b.preflight},
		{"Prepare user and security updates", b.prepare},
		{"Join Tailscale", b.join},
		{"Prove SSH access over Tailscale", b.prove},
		{"Arm rollback", b.arm},
		{"Restrict SSH and firewall", b.lockdown},
		{"Verify posture and disarm rollback", b.verify},
	}
	for i, step := range steps {
		start := time.Now()
		err := step.run(ctx)
		line := fmt.Sprintf("[%d/%d] %s (%s)", i+1, len(steps), step.name, time.Since(start).Round(time.Millisecond))
		if err != nil {
			progress.Error(line)
			return err
		}
		progress.Step(line)
	}
	if err := b.finish(); err != nil {
		return err
	}
	if b.Tag == "" {
		return progress.Note("Joined without --tag. Manage tags and check key expiry in Tailscale. Personal devices normally have key expiry enabled.")
	}
	if err := progress.FileHeader("Tailscale ACL snippet"); err != nil {
		return err
	}
	_, err := io.WriteString(out, b.acl)
	return err
}

// ValidateBeforeGeneration checks inputs before creating local files and
// retains the join key because --auth-key-file may be a one-shot pipe.
func (opts *Options) ValidateBeforeGeneration() error {
	b := bootstrap{Options: *opts}
	if err := b.validateInputs(); err != nil {
		return err
	}
	opts.secret = b.secret
	return nil
}

func (b *bootstrap) validate() error {
	if err := b.validateInputs(); err != nil {
		return err
	}
	key, err := validate.LoadPublicKey(b.Pubkey)
	b.key = key
	return err
}

func (b *bootstrap) validateInputs() error {
	if b.Rollback < 15*time.Second {
		return errors.New("--rollback must be at least 15s")
	}
	if err := validate.Username(b.User); err != nil {
		return err
	}
	if err := validate.Tag(b.Tag); err != nil {
		return err
	}
	if err := validate.Admin(b.Admin); err != nil {
		return err
	}
	if err := validate.TestSource(b.TestSource); err != nil {
		return err
	}
	var err error
	b.config.User = b.User
	b.config.Ports, err = validate.Ports(b.AllowPublicTCP)
	if err != nil {
		return err
	}
	if slices.Contains(b.config.Ports, b.SSH.Port) {
		return errors.New("--allow-public-tcp cannot include the SSH port")
	}
	b.acl, err = render.ACL(b.Tag, b.Admin, b.TestSource, b.SSH.Port)
	if err != nil {
		return err
	}
	name := b.AuthKeyEnv
	if name == "" {
		name = "FAIRTAIL_TS_AUTHKEY"
	}
	if err := validate.AuthKeyEnv(name); err != nil {
		return err
	}
	if b.secret != "" {
		return nil
	}
	if b.AuthKeyFile != "" {
		data, err := os.ReadFile(b.AuthKeyFile)
		if err != nil {
			return errors.New("cannot read --auth-key-file")
		}
		b.secret = strings.TrimSpace(string(data))
	} else {
		b.secret = strings.TrimSpace(os.Getenv(name))
		if b.secret == "" && b.AllowBrowser {
			return nil
		}
	}
	if b.secret == "" || strings.IndexFunc(b.secret, unicode.IsSpace) >= 0 || strings.ContainsRune(b.secret, 0) {
		return fmt.Errorf("supply one non-empty Tailscale key via --auth-key-file or %q", name)
	}
	return nil
}

func checkProofIdentity(path string, want ssh.PublicKey) error {
	missing := fmt.Errorf("%w: SSH proofs require the key matching --pubkey in --identity or SSH_AUTH_SOCK", ErrUsage)
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return missing
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return missing
	}
	signer, err := ssh.ParsePrivateKey(data)
	var encrypted *ssh.PassphraseMissingError
	if errors.As(err, &encrypted) {
		return fmt.Errorf("%w: %q is passphrase-protected. Load it with ssh-add before retrying", ErrUsage, path)
	}
	if err != nil || !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		return missing
	}
	return nil
}

// A password can bootstrap the host but cannot authenticate either proof.
func hasProofKey(ctx context.Context, cfg sshclient.Config, want ssh.PublicKey) bool {
	if cfg.IdentityFile != "" {
		data, err := os.ReadFile(cfg.IdentityFile)
		if err != nil {
			return false
		}
		signer, err := ssh.ParsePrivateKey(data)
		var encrypted *ssh.PassphraseMissingError
		if errors.As(err, &encrypted) {
			return true
		}
		if err != nil {
			return false
		}
		if bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
			return true
		}
	}
	socket := os.Getenv("SSH_AUTH_SOCK")
	if socket == "" {
		return false
	}
	if cfg.DialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.DialTimeout)
		defer cancel()
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	keys, err := agent.NewClient(conn).List()
	if err != nil {
		return false
	}
	for _, key := range keys {
		if bytes.Equal(key.Blob, want.Marshal()) {
			return true
		}
	}
	return false
}

func (b *bootstrap) preflight(ctx context.Context) error {
	if err := b.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	proofKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(b.key))
	if err != nil {
		return err
	}
	proofSSH := b.SSH
	if b.ProofIdentity != "" || b.SSH.PromptPassword != nil {
		// Prefer the agent over opening an implicit private key. An auto-selected
		// proof key can differ from the explicit login identity.
		if !hasProofKey(ctx, proofSSH, proofKey) {
			if err := checkProofIdentity(b.ProofIdentity, proofKey); err != nil {
				return err
			}
			proofSSH.IdentityFile = b.ProofIdentity
			if b.SSH.IdentityFile == "" {
				b.SSH.IdentityFile = b.ProofIdentity
			}
		}
	}
	if b.Confirm != nil {
		if err := b.Confirm(b.secret == ""); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := b.dial(ctx, b.SSH)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUsage, b.diagnostic(err))
	}
	b.host = remote{runner: r}
	if err := b.checkPrivileges(ctx); err != nil {
		return err
	}
	read := b.host.reader(ctx)
	b.profile, err = osprofile.Detect(read)
	if err != nil {
		return err
	}
	if err := b.host.run(ctx, "test", "-d", "/run/systemd/system"); err != nil {
		return errors.New("systemd is required")
	}
	if err := b.checkRollback(ctx); err != nil {
		return err
	}
	if err := check.Preflight(read); err != nil {
		return errors.New(b.diagnostic(err))
	}
	b.tailSSH = proofSSH
	b.tailSSH.TrustUnknownHost = nil
	b.tailSSH.PromptPassword = nil
	b.tailSSH.User = b.User
	b.tailSSH.PreferredPublicKey = proofKey
	if b.TailscaleKnownHosts != "" {
		b.tailSSH.HostKeyCallback = nil
		b.tailSSH.HostKeyAlgorithms = nil
		b.tailSSH.KnownHostsFiles = []string{b.TailscaleKnownHosts}
	} else {
		key := verifiedHostKey(r)
		if key == nil {
			return errors.New("initial SSH connection did not provide a verified host key")
		}
		b.tailSSH.PinHostKey(key)
	}
	return nil
}

func verifiedHostKey(r sshclient.Runner) ssh.PublicKey {
	if verified, ok := r.(interface{ HostKey() ssh.PublicKey }); ok {
		return verified.HostKey()
	}
	return nil
}

func (b *bootstrap) checkPrivileges(ctx context.Context) error {
	// Check the login itself first. Minimal images may not have sudo yet.
	raw, err := b.host.read(ctx, "id", "-u")
	uid, parseErr := strconv.ParseUint(strings.TrimSpace(raw), 10, 32)
	if err != nil || parseErr != nil {
		return errors.New("cannot check root or sudo access: id -u failed")
	}
	if uid == 0 {
		return nil
	}

	// A sudo rule may allow true alone or default to a non-root account.
	b.host.sudo = true
	if err := b.host.run(ctx, "true"); err == nil {
		elevated, err := b.host.read(ctx, "id", "-u")
		if err == nil && strings.TrimSpace(elevated) == "0" {
			return nil
		}
	}
	return fmt.Errorf("connect as root@%s or install sudo and grant passwordless sudo to %s", b.SSH.Host, b.SSH.User)
}

func (b *bootstrap) diagnostic(err error) string {
	return b.redact(err.Error())
}

func (b *bootstrap) redact(s string) string {
	if b.secret == "" {
		return s
	}
	return strings.ReplaceAll(s, b.secret, "[redacted]")
}

func (b *bootstrap) fresh(ctx context.Context) (sshclient.Runner, error) {
	cfg := b.tailSSH
	cfg.Host = b.config.IP
	return b.dial(ctx, cfg)
}

func (b *bootstrap) prove(ctx context.Context) error {
	r, err := b.fresh(ctx)
	if err == nil {
		defer closeRunner(r)
		err = (remote{runner: r}).run(ctx, "sh", "-c", "id && sudo -n true")
	}
	if err != nil {
		return fmt.Errorf("SSH proof failed for %s@%s: %s. Public SSH and firewall were not changed.", b.User, b.config.IP, b.diagnostic(err))
	}
	return nil
}

func (b *bootstrap) rollbackError(err error) error {
	return fmt.Errorf("%w. The rollback timer will restore access %s after it was armed", err, b.Rollback)
}

// A reload can briefly close the listening socket. Limit retries without
// shortening the normal handshake timeout for any attempt.
func (b *bootstrap) reconnect(ctx context.Context) (sshclient.Runner, error) {
	const delay = 250 * time.Millisecond
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := b.fresh(ctx)
		if err == nil || time.Until(deadline) <= delay {
			return r, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
			if !time.Now().Before(deadline) {
				return nil, err
			}
		}
	}
}

func (b *bootstrap) verify(ctx context.Context) error {
	r, err := b.reconnect(ctx)
	if err != nil {
		return b.rollbackError(fmt.Errorf("second SSH connection failed: %s", b.diagnostic(err)))
	}
	defer closeRunner(r)
	report, err := check.Run(ctx, r, b.config.IP, check.Options{LoginUser: b.User, AllowPublicTCP: b.config.Ports})
	if err != nil {
		return b.rollbackError(errors.New("SSH connection lost during verification"))
	}
	for _, row := range report.Checks {
		if !row.Passed {
			return b.rollbackError(fmt.Errorf("%s failed: %s", row.Name, b.redact(row.Detail)))
		}
	}
	if !report.Passed || len(report.Checks) != 5 {
		return b.rollbackError(errors.New("incomplete host audit"))
	}
	// The original connection may have gone away during the SSH restart.
	if err := b.disarm(ctx, remote{runner: r, sudo: true}); err != nil {
		return err
	}

	// The final connection may have used a separate --tailscale-known-hosts
	// file. Record its key in the file that a subsequent check will read.
	if key := verifiedHostKey(r); key != nil {
		if err := b.SSH.SaveVerifiedHostKey(b.config.IP, key); err != nil {
			ui.New(b.out).Warn("Could not save the Tailscale host key to known_hosts: " + b.diagnostic(err))
		}
	}
	return nil
}

type remote struct {
	runner sshclient.Runner
	sudo   bool
}

func closeRunner(r sshclient.Runner) {
	if c, ok := r.(io.Closer); ok {
		c.Close()
	}
}

func (r remote) reader(ctx context.Context) osprofile.Read {
	return func(args ...string) (string, error) { return r.read(ctx, args...) }
}

// Never copy remote output, argv or transport errors into diagnostics.
// In particular tailscale up can include the auth key in its response.
func (r remote) read(ctx context.Context, args ...string) (string, error) {
	command := args[0]
	if r.sudo {
		args = append([]string{"sudo", "-n", "--"}, args...)
	}
	result, err := r.runner.Run(ctx, args...)
	if err != nil || result.ExitCode != 0 {
		return "", fmt.Errorf("%s failed (exit %d)", command, result.ExitCode)
	}
	return result.Stdout, nil
}

func (r remote) run(ctx context.Context, args ...string) error {
	_, err := r.read(ctx, args...)
	return err
}

func (r remote) write(ctx context.Context, file render.File, mode os.FileMode) error {
	if err := r.runner.WriteFile(ctx, file.Path, []byte(file.Content), mode, r.sudo); err != nil {
		return fmt.Errorf("cannot write %s", file.Path)
	}
	return nil
}
