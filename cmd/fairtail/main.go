package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/ui"
	"github.com/Fairwarn/fairtail/internal/validate"
	"github.com/Fairwarn/fairtail/internal/version"
)

const usage = `Usage: fairtail [--help | --version | version]

  fairtail cloud-init [--config FILE] [--user NAME] [--pubkey FILE_OR_KEY] [--tag TAG]
                      [--port N] [--allow-public-tcp PORTS]... [--out FILE]
  fairtail plan [--config FILE] [--out-dir DIR] [--user NAME] [--pubkey FILE_OR_KEY] [--tag TAG] [--admin PRINCIPAL]
                [--test-src PRINCIPAL] [--allow-public-tcp PORTS]... [--tailscale-ip IP]
                [--identity FILE] [--port N]
  fairtail up USER@HOST [--config FILE] [--user NAME] [--yes] [--pubkey FILE_OR_KEY] [--tag TAG] [--admin PRINCIPAL]
              [--test-src PRINCIPAL] [--allow-public-tcp PORTS]... [--auth-key-file FILE]
              [--identity FILE] [--known-hosts FILE] [--tailscale-known-hosts FILE]
              [--port N] [--timeout DURATION] [--rollback DURATION]
              --initial-host-key-file is an alias for --known-hosts.
              The admin defaults to ops. Use browser login at a terminal.
              --yes or non-terminal input requires --auth-key-file or FAIRTAIL_TS_AUTHKEY
              (override the variable name with --auth-key-env NAME).
  fairtail check USER@HOST [--config FILE] [--identity FILE] [--known-hosts FILE] [--port N]
                 [--allow-public-tcp PORTS]... [--json] [--timeout DURATION] [--no-sudo]
  fairtail acl snippet --tag TAG --admin PRINCIPAL [--test-src PRINCIPAL] [--port N]

  -h, --help          Show this help
      --version       Print the version and commit (alias: version)`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 1 {
		switch args[0] {
		case "--help", "-h":
			fmt.Fprintln(stdout, usage)
			return 0
		case "--version", "version":
			fmt.Fprintln(stdout, version.String())
			return 0
		}
	}
	switch args[0] {
	case "cloud-init":
		return cloudInit(args[1:], stdout, stderr)
	case "up":
		return runUp(args[1:], stdout, stderr, dialHost)
	case "check":
		return runCheck(args[1:], stdout, stderr, auditHost)
	case "plan":
		return preview(args[1:], true, stdout, stderr)
	case "acl":
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			fmt.Fprintln(stdout, usage)
			return 0
		}
		if len(args) > 1 && args[1] == "snippet" {
			return preview(args[2:], false, stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

func preview(args []string, plan bool, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tag, admin, key, identity, testSrc string
	var outDir string
	var port int
	placeholder := true
	var config render.Config
	var ports []string
	flags.StringVar(&tag, "tag", "", "Tailscale tag")
	flags.IntVar(&port, "port", 22, "SSH port allowed in the policy snippet")
	if plan {
		flags.String("config", "", "host profile")
		flags.Func("out-dir", "write rendered files", func(dir string) error {
			if dir == "" {
				return errors.New("--out-dir requires a directory")
			}
			outDir = dir
			return nil
		})
		admin = "group:ops"
		flags.StringVar(&config.User, "user", "", "non-root username")
		flags.StringVar(&config.IP, "tailscale-ip", "100.64.0.10", "Tailscale IPv4 address")
		flags.StringVar(&identity, "identity", "", "look for FILE.pub first")
		flags.StringVar(&key, "pubkey", "", "public key or file")
		flags.Func("allow-public-tcp", "public TCP ports", func(s string) error {
			ports = append(ports, s)
			return nil
		})
	}
	flags.StringVar(&admin, "admin", admin, "administrator principal")
	flags.StringVar(&testSrc, "test-src", "", "policy test user or group")
	err := flags.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fail := func(err error) int {
		ui.New(stderr).Error(err.Error())
		return 2
	}
	if err := applyProfile(flags); err != nil {
		return fail(err)
	}
	if port < 1 || port > 65535 {
		return fail(errors.New("--port must be between 1 and 65535"))
	}
	if !plan && tag == "" {
		return fail(errors.New("acl snippet requires --tag"))
	}
	if err := validate.Tag(tag); err != nil {
		return fail(err)
	}
	if err := validate.Admin(admin); err != nil {
		return fail(err)
	}
	testSet := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tailscale-ip":
			placeholder = false
		case "test-src":
			testSet = true
		}
	})
	if !testSet {
		testSrc = admin
	}
	if err := validate.TestSource(testSrc); err != nil {
		return fail(err)
	}
	acl, err := render.ACL(tag, admin, testSrc, port)
	if err != nil {
		return fail(err)
	}
	if plan {
		if err := validate.Username(config.User); err != nil {
			return fail(err)
		}
		if err := validate.TailscaleIP(config.IP); err != nil {
			return fail(err)
		}
		config.Ports, err = validate.Ports(ports)
		if err != nil {
			return fail(err)
		}
		if slices.Contains(config.Ports, port) {
			return fail(errors.New("--allow-public-tcp cannot include the SSH port"))
		}
		if key == "" {
			key, err = findPublicKey(identity)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stderr, "Using SSH public key %q\n", key)
		}
		if err := validate.PublicKey(key); err != nil {
			return fail(err)
		}
		files, err := render.Files(config)
		if err != nil {
			return fail(err)
		}
		if outDir != "" {
			if acl != "" {
				files = append(files, render.File{Path: "acl-snippet.hujson", Content: acl})
			}
			if err := writePlan(stdout, outDir, files); err != nil {
				return fail(err)
			}
			return 0
		}
		output := ui.New(stdout)
		if err := output.Header("Fairtail plan"); err != nil {
			return fail(err)
		}
		if placeholder {
			if err := output.Note("100.64.0.10 is a preview placeholder. fairtail up replaces it with the host's Tailscale IP."); err != nil {
				return fail(err)
			}
		}
		for _, file := range files {
			if err := output.FileHeader(file.Path); err != nil {
				return fail(err)
			}
			if _, err := fmt.Fprint(stdout, file.Content); err != nil {
				return fail(err)
			}
		}
		if tag == "" {
			if err := output.Note("--tag omitted. Join as a personal tailnet device. Pass --tag tag:vps for an ACL-isolated node and an ACL snippet."); err != nil {
				return fail(err)
			}
			return 0
		}
		if err := output.FileHeader("Tailscale ACL snippet"); err != nil {
			return fail(err)
		}
	}
	if _, err := fmt.Fprint(stdout, acl); err != nil {
		return fail(err)
	}
	return 0
}
