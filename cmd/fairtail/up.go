package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/Fairwarn/fairtail/internal/sshclient"
	"github.com/Fairwarn/fairtail/internal/ui"
	"github.com/Fairwarn/fairtail/internal/up"
	"github.com/Fairwarn/fairtail/internal/validate"
)

func dialHost(ctx context.Context, cfg sshclient.Config) (sshclient.Runner, error) {
	return sshclient.Dial(ctx, cfg)
}

func runUp(args []string, stdout, stderr io.Writer, dial up.Dialer) int {
	return runUpTerminal(args, stdout, stderr, dial, term.IsTerminal(int(os.Stdin.Fd())))
}

func runUpTerminal(args []string, stdout, stderr io.Writer, dial up.Dialer, tty bool) int {
	fail := func(msg string) int { ui.New(stderr).Error(msg); return 2 }
	var opts up.Options
	var yes bool
	var target, knownHosts string
	f := flag.NewFlagSet("up", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.String("config", "", "host profile")

	f.BoolVar(&yes, "yes", false, "run without prompts")
	f.StringVar(&opts.AuthKeyEnv, "auth-key-env", "FAIRTAIL_TS_AUTHKEY", "environment variable containing the join key")
	f.StringVar(&opts.User, "user", "ops", "non-root login")
	f.StringVar(&opts.Pubkey, "pubkey", "", "public key or file")
	f.StringVar(&opts.Tag, "tag", "", "Tailscale tag")
	f.StringVar(&opts.Admin, "admin", "group:ops", "administrator principal")
	f.StringVar(&opts.TestSource, "test-src", "", "policy test user or group")
	f.StringVar(&opts.AuthKeyFile, "auth-key-file", "", "single-use Tailscale auth key file")
	f.StringVar(&opts.SSH.IdentityFile, "identity", "", "private key file")
	f.StringVar(&knownHosts, "initial-host-key-file", "", "verified host keys")
	f.StringVar(&knownHosts, "known-hosts", "", "verified host keys")
	f.StringVar(&opts.TailscaleKnownHosts, "tailscale-known-hosts", "", "verified keys for the Tailscale address")
	f.IntVar(&opts.SSH.Port, "port", 22, "SSH port")
	f.DurationVar(&opts.SSH.DialTimeout, "timeout", 2*time.Minute, "timeout for connecting and for each command")
	f.DurationVar(&opts.Rollback, "rollback", up.DefaultRollback, "rollback delay")
	f.Func("allow-public-tcp", "public TCP ports", func(value string) error {
		opts.AllowPublicTCP = append(opts.AllowPublicTCP, value)
		return nil
	})
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	// Flag errors can quote an argument. Never echo anything supplied on
	// the command line, even when someone tries --auth-key by mistake.
	err := f.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if err != nil {
		return fail("invalid up flags. Use --auth-key-file or FAIRTAIL_TS_AUTHKEY for the Tailscale key")
	}
	if err := applyProfile(f); err != nil {
		return fail(err.Error())
	}
	if f.NArg() == 1 && target == "" {
		target = f.Arg(0)
	} else if f.NArg() != 0 {
		return fail(usage)
	}
	user, host, _ := strings.Cut(target, "@")
	host, ok := parseHost(host)
	if !ok || (user != "root" && validate.Username(user) != nil) {
		return fail("up requires user@host")
	}
	opts.SSH.User, opts.SSH.Host = user, host
	if opts.SSH.Port < 1 || opts.SSH.Port > 65535 {
		return fail("--port must be between 1 and 65535")
	}
	if opts.SSH.DialTimeout <= 0 {
		return fail("--timeout must be positive")
	}
	if opts.Rollback < 15*time.Second {
		return fail("--rollback must be at least 15s")
	}
	opts.SSH.CommandTimeout = opts.SSH.DialTimeout
	if knownHosts != "" {
		opts.SSH.KnownHostsFiles = []string{knownHosts}
	}
	optsTest := opts.Admin
	f.Visit(func(flag *flag.Flag) {
		if (flag.Name == "initial-host-key-file" || flag.Name == "known-hosts") && knownHosts == "" {
			err = errors.New("host key file requires a path")
		}
		if flag.Name == "timeout" {
			opts.PackageTimeout = opts.SSH.DialTimeout
		}
		if flag.Name == "test-src" {
			optsTest = opts.TestSource
		}
		if flag.Name == "auth-key-file" && opts.AuthKeyFile == "" {
			err = errors.New("--auth-key-file requires a path")
		}
	})
	if err != nil {
		return fail(err.Error())
	}
	opts.TestSource = optsTest
	tty = tty && !yes
	opts.AllowBrowser = tty
	if err := validate.AuthKeyEnv(opts.AuthKeyEnv); err != nil {
		return fail(err.Error())
	}
	if err := opts.ValidateBeforeGeneration(); err != nil {
		return fail(err.Error())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	promptCtx, cancel := context.WithTimeout(ctx, opts.SSH.DialTimeout)
	defer cancel()
	if opts.Pubkey == "" {
		opts.Pubkey, err = findPublicKey(opts.SSH.IdentityFile)
		if tty && errors.Is(err, errNoPublicKey) {
			opts.Pubkey, err = offerKey(promptCtx, stderr)
		}
		if err != nil {
			return fail(err.Error())
		}
		opts.ProofIdentity = strings.TrimSuffix(opts.Pubkey, ".pub")
		fmt.Fprintf(stderr, "Using SSH public key %q\n", opts.Pubkey)
	}
	if tty {
		opts.Confirm = func(browser bool) error { return confirmUp(promptCtx, stderr, opts, browser) }
		if knownHosts == "" {
			opts.SSH.TrustUnknownHost = func(hostname string, _ net.Addr, key ssh.PublicKey) (bool, error) {
				fmt.Fprintf(stderr, "Verify the %s host key for %s independently: %s\nTrust and save to known_hosts? [y/N]: ", key.Type(), hostname, ssh.FingerprintSHA256(key))
				reply, err := terminalLine(promptCtx, false)
				switch strings.ToLower(strings.TrimSpace(reply)) {
				case "y", "yes":
					return true, err
				}
				return false, err
			}
		}
		opts.SSH.PromptPassword = func(prompt string) (string, error) {
			fmt.Fprintf(stderr, "%s@%s %s", user, host, prompt)
			password, err := terminalLine(promptCtx, true)
			fmt.Fprintln(stderr)
			return password, err
		}
	}

	if err := up.Run(ctx, opts, dial, stdout); err != nil {
		ui.New(stderr).Error(err.Error())
		if errors.Is(err, up.ErrUsage) {
			return 2
		}
		return 1
	}
	return 0
}

func confirmUp(ctx context.Context, out io.Writer, opts up.Options, browser bool) error {
	join := "auth key"
	if browser {
		join = "browser login"
	}
	if opts.Tag != "" {
		join += " with " + opts.Tag
	}
	fmt.Fprintf(out, "Target: %s@%s\nAdmin: %s with SSH public key %q\nTailscale: %s\nSafety net: prove SSH over Tailscale before closing public port %d, with %gs auto-rollback\nProceed? [y/N]: ", opts.SSH.User, opts.SSH.Host, opts.User, opts.Pubkey, join, opts.SSH.Port, opts.Rollback.Seconds())
	answer, err := terminalLine(ctx, false)
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	default:
		return errors.New("cancelled before connecting")
	}
}
