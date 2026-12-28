package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Fairwarn/fairtail/internal/check"
	"github.com/Fairwarn/fairtail/internal/sshclient"
	"github.com/Fairwarn/fairtail/internal/ui"
	"github.com/Fairwarn/fairtail/internal/validate"
)

func auditHost(cfg sshclient.Config, opts check.Options) (check.Report, error) {
	ctx := context.Background()
	client, err := sshclient.Dial(ctx, cfg)
	if err != nil {
		return check.Report{}, err
	}
	defer client.Close()
	return check.Run(ctx, client, cfg.Host, opts)
}

var hostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func parseHost(host string) (string, bool) {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		ip, err := netip.ParseAddr(host[1 : len(host)-1])
		return ip.String(), err == nil && ip.Is6() && ip.Zone() == ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return host, ip.Zone() == ""
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 {
		return "", false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !hostLabel.MatchString(label) {
			return "", false
		}
	}
	return host, true
}

func runCheck(args []string, stdout, stderr io.Writer, audit func(sshclient.Config, check.Options) (check.Report, error)) int {
	fail := func(err error) int {
		ui.New(stderr).Error(err.Error())
		return 2
	}
	var cfg sshclient.Config
	var opts check.Options
	var knownHosts, target string
	var ports []string
	var asJSON bool
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.String("config", "", "host profile")

	flags.StringVar(&cfg.IdentityFile, "identity", "", "private key file")
	flags.StringVar(&knownHosts, "known-hosts", "", "verified host keys")
	flags.IntVar(&cfg.Port, "port", 22, "SSH port")
	flags.DurationVar(&cfg.DialTimeout, "timeout", 15*time.Second, "timeout for connecting and for each command")
	flags.BoolVar(&opts.NoSudo, "no-sudo", false, "run all probes without sudo")
	flags.BoolVar(&asJSON, "json", false, "print JSON")
	flags.Func("allow-public-tcp", "public TCP ports", func(value string) error {
		ports = append(ports, value)
		return nil
	})
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		if _, err := fmt.Fprintln(stdout, usage); err != nil {
			return fail(err)
		}
		return 0
	}
	if err != nil {
		return fail(err)
	}
	if err := applyProfile(flags); err != nil {
		return fail(err)
	}
	if flags.NArg() == 1 && target == "" {
		target = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return fail(errors.New(usage))
	}
	user, host, _ := strings.Cut(target, "@")
	host, ok := parseHost(host)
	if !ok || (user != "root" && validate.Username(user) != nil) {
		return fail(errors.New("check requires user@host"))
	}
	cfg.User, cfg.Host = user, host
	opts.LoginUser = user
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fail(errors.New("--port must be between 1 and 65535"))
	}
	if cfg.DialTimeout <= 0 {
		return fail(errors.New("--timeout must be positive"))
	}
	cfg.CommandTimeout = cfg.DialTimeout
	if knownHosts != "" {
		cfg.KnownHostsFiles = []string{knownHosts}
	}
	opts.AllowPublicTCP, err = validate.Ports(ports)
	if err != nil {
		return fail(err)
	}
	if slices.Contains(opts.AllowPublicTCP, cfg.Port) {
		return fail(errors.New("--allow-public-tcp cannot include the SSH port"))
	}
	report, err := audit(cfg, opts)
	if err != nil {
		return fail(err)
	}
	if asJSON {
		err = json.NewEncoder(stdout).Encode(report)
	} else {
		err = printReport(ui.New(stdout), report)
	}
	if err != nil {
		return fail(err)
	}
	if !report.Passed {
		return 1
	}
	return 0
}

func printReport(out ui.UI, report check.Report) error {
	if err := out.Header("Fairtail check " + report.Host); err != nil {
		return err
	}
	width, passed := 0, 0
	for _, row := range report.Checks {
		width = max(width, len(row.Name))
	}
	for _, row := range report.Checks {
		if row.Passed {
			passed++
		}
		detail := strings.ReplaceAll(row.Detail, "\n", "; ")
		if err := out.CheckRow(fmt.Sprintf("%-*s  %s", width, row.Name, detail), row.Passed); err != nil {
			return err
		}
	}
	status := "FAIL"
	if report.Passed {
		status = "PASS"
	}
	return out.Header(fmt.Sprintf("Result: %s (%d/%d checks)", status, passed, len(report.Checks)))
}
