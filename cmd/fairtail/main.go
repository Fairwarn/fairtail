package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Fairwarn/fairtail/internal/version"
)

const usage = `Usage: fairtail [--help | --version | version]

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
			fmt.Fprintf(stdout, "fairtail %s (%s)\n", version.Version, version.Commit)
			return 0
		}
	}
	fmt.Fprintln(stderr, usage)
	return 2
}
