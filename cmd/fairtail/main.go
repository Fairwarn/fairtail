package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/ui"
	"github.com/Fairwarn/fairtail/internal/validate"
	"github.com/Fairwarn/fairtail/internal/version"
)

const usage = `Usage: fairtail [--help | --version | version]

  fairtail plan --user NAME --pubkey FILE_OR_KEY --tag TAG [--admin PRINCIPAL]
                [--allow-public-tcp PORTS]... [--tailscale-ip IP]
  fairtail acl snippet --tag TAG --admin PRINCIPAL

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
	case "plan":
		return preview(args[1:], true, stdout, stderr)
	case "acl":
		if len(args) > 1 && args[1] == "snippet" {
			return preview(args[2:], false, stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

func preview(args []string, plan bool, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("fairtail", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tag, admin, key string
	var config render.Config
	var ports []string
	flags.StringVar(&tag, "tag", "", "Tailscale tag")
	if plan {
		admin = "autogroup:admin"
		flags.StringVar(&config.User, "user", "", "non-root username")
		flags.StringVar(&config.IP, "tailscale-ip", "100.64.0.10", "Tailscale IPv4 address")
		flags.StringVar(&key, "pubkey", "", "public key or file")
		flags.Func("allow-public-tcp", "public TCP ports", func(s string) error {
			ports = append(ports, s)
			return nil
		})
	}
	flags.StringVar(&admin, "admin", admin, "administrator principal")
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
	if err := validate.Tag(tag); err != nil {
		return fail(err)
	}
	if err := validate.Admin(admin); err != nil {
		return fail(err)
	}
	acl, err := render.ACL(tag, admin)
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
		if err := validate.PublicKey(key); err != nil {
			return fail(err)
		}
		files, err := render.Files(config)
		if err != nil {
			return fail(err)
		}
		output := ui.New(stdout)
		output.Header("Fairtail plan")
		for _, file := range files {
			output.FileHeader(file.Path)
			fmt.Fprint(stdout, file.Content)
		}
		output.FileHeader("Tailscale ACL snippet")
	}
	fmt.Fprint(stdout, acl)
	return 0
}
