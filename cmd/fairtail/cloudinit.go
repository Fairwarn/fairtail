package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Fairwarn/fairtail/internal/render"
	"github.com/Fairwarn/fairtail/internal/validate"
)

func cloudInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cloud-init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("config", "", "host profile")
	user := fs.String("user", "ops", "non-root username")
	key := fs.String("pubkey", "", "public key or file")
	tag := fs.String("tag", "", "Tailscale tag")
	port := fs.Int("port", 22, "SSH port")
	out := fs.String("out", "", "output file")
	var ports []string
	fs.Func("allow-public-tcp", "public TCP ports", func(s string) error { ports = append(ports, s); return nil })
	err := fs.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid cloud-init arguments (see fairtail --help)")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, err); return 2 }
	if err := applyProfile(fs); err != nil {
		return fail(err)
	}
	if err := validate.Username(*user); err != nil {
		return fail(err)
	}
	if err := validate.Tag(*tag); err != nil {
		return fail(err)
	}
	if strings.Contains(*user+*tag, "tskey-") {
		return fail(errors.New("cloud-init does not accept Tailscale keys"))
	}
	if *port < 1 || *port > 65535 {
		return fail(errors.New("--port must be between 1 and 65535"))
	}
	allowed, err := validate.Ports(ports)
	if err != nil {
		return fail(err)
	}
	if slices.Contains(allowed, *port) {
		return fail(errors.New("--allow-public-tcp cannot include the SSH port"))
	}
	if *key == "" {
		*key, err = findPublicKey("")
		if err != nil {
			return fail(err)
		}
	}
	pub, err := validate.LoadPublicKey(*key)
	if err != nil {
		return fail(err)
	}
	data, err := render.CloudInit(render.Config{User: *user, Ports: allowed}, pub, *tag, *port)
	if err != nil {
		return fail(err)
	}
	if *out == "" {
		_, err = io.WriteString(stdout, data)
	} else if err = validateDestination(*out); err == nil {
		err = writeArtifact(*out, data)
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
