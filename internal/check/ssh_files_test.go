package check

import (
	"slices"
	"strings"
	"testing"

	"github.com/Fairwarn/fairtail/internal/sshclient"
)

func TestMatchBlocks(t *testing.T) {
	for _, directive := range []string{`"Match" User root`, `'mAtCh'=all`, "Match\tGroup ops"} {
		f := healthy(t)
		f.output[mainConfig] = directive
		f.check(Options{}, "ssh")
	}

	f := healthy(t)
	f.output[mainConfig] += "\nInclude /etc/extra/sshd.conf"
	f.output["cat /etc/extra/sshd.conf"] = "Match User other\nPasswordAuthentication yes"
	report := f.check(Options{}, "ssh")
	if detail := report.Checks[1].Detail; !strings.Contains(detail, "/etc/extra/sshd.conf") || !strings.Contains(detail, "Match") {
		t.Fatal(detail)
	}
}

func TestRecursiveIncludes(t *testing.T) {
	f := healthy(t)
	f.output["cat "+sshDropIn] += `
"Include" = "extra settings" /etc/extra/*/ssh-?.conf # other files
`
	f.output["cat /etc/ssh/extra settings"] = "Include sshd_config\n# Match User root"
	f.output["find -H /etc/extra -mindepth 1 -maxdepth 1 -name * -xtype d -print0"] = "/etc/extra/ops\x00"
	f.output["find -H /etc/extra/ops -mindepth 1 -maxdepth 1 -name ssh-?.conf -print0"] = "/etc/extra/ops/ssh-a.conf\x00"
	f.output["cat /etc/extra/ops/ssh-a.conf"] = "Include more.conf"
	const nested = "cat /etc/ssh/more.conf"
	f.output[nested] = "PasswordAuthentication no"
	f.check(Options{})
	if !slices.Contains(f.calls, nested) || !slices.Contains(f.calls, "cat /etc/ssh/extra settings") {
		t.Fatalf("missing recursive reads: %q", f.calls)
	}
	f.output[nested] = `"Match" Address 192.0.2.1`
	f.check(Options{}, "ssh")
	f.failures[nested] = sshclient.Result{ExitCode: 1, Stderr: "permission denied"}
	f.check(Options{}, "ssh")
}

func TestIncludeSyntax(t *testing.T) {
	for _, input := range []string{`Include "unterminated`, `Include empty\`, "Include # missing path", `Include ""`} {
		if _, err := sshIncludes(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
	got, err := sshIncludes(`# Include ignored
INCLUDE="/etc/ssh/extra file" 'more files' escaped\ space # comment`)
	if err != nil || !slices.Equal(got, []string{"/etc/ssh/extra file", "more files", "escaped space"}) {
		t.Fatalf("includes %q, err %v", got, err)
	}
}

func TestSSHDefaults(t *testing.T) {
	f := healthy(t)
	f.output[sshDefaultsCheck] = "absent"
	delete(f.output, sshDefaultsFile)
	f.check(Options{})
	f.output[sshDefaultsCheck] = "present"
	for _, empty := range []string{"", "SSHD_OPTS=", `SSHD_OPTS=""`, `SSHD_OPTS=''`, "# SSHD_OPTS=-v\nOTHER=1"} {
		f.output[sshDefaultsFile] = empty
		f.check(Options{})
	}
	for _, opts := range []string{`SSHD_OPTS="-o PermitRootLogin=yes"`, `SSHD_OPTS='-f /etc/other'`, "export SSHD_OPTS=unknown", " SSHD_OPTS = -v"} {
		f.output[sshDefaultsFile] = opts
		report := f.check(Options{}, "ssh")
		if detail := report.Checks[1].Detail; !strings.Contains(detail, "SSHD_OPTS") || strings.Contains(detail, opts) {
			t.Fatal(detail)
		}
	}
	f.failures[sshDefaultsFile] = sshclient.Result{ExitCode: 1, Stderr: "permission denied"}
	f.check(Options{}, "ssh")
}
