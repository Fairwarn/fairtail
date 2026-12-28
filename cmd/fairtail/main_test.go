package main

import (
	"bytes"
	"testing"

	"github.com/Fairwarn/fairtail/internal/version"
)

func TestRun(t *testing.T) {
	build := "fairtail " + version.Version + " (" + version.Commit + ")\n"
	for _, tc := range []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{nil, 0, usage + "\n", ""},
		{[]string{"-h"}, 0, usage + "\n", ""},
		{[]string{"--help"}, 0, usage + "\n", ""},
		{[]string{"acl", "--help"}, 0, usage + "\n", ""},
		{[]string{"--version"}, 0, build, ""},
		{[]string{"version"}, 0, build, ""},
		{[]string{"unknown"}, 2, "", usage + "\n"},
		{[]string{"--unknown"}, 2, "", usage + "\n"},
		{[]string{"version", "--unknown"}, 2, "", usage + "\n"},
	} {
		var stdout, stderr bytes.Buffer
		code := run(tc.args, &stdout, &stderr)
		if code != tc.code || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
			t.Errorf("run(%q) returned %d, stdout %q, stderr %q", tc.args, code, stdout.String(), stderr.String())
		}
	}
}
