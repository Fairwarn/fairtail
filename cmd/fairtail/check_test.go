package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Fairwarn/fairtail/internal/check"
	"github.com/Fairwarn/fairtail/internal/sshclient"
)

func testReport(pass bool) check.Report {
	report := check.Report{Host: "example.org", Passed: pass}
	for i, id := range []string{"listeners", "ssh", "boot", "firewall", "health"} {
		report.Checks = append(report.Checks, check.CheckResult{ID: id, Name: id, Passed: i != 0 || pass, Summary: "summary", Detail: "evidence"})
	}
	return report
}

func TestCheckFlagsAndJSON(t *testing.T) {
	args := []string{"ops@example.org", "--json", "--identity", "id", "--known-hosts", "keys", "--port", "2222", "--timeout", "4s", "--allow-public-tcp", "443,80", "--allow-public-tcp", "443", "--no-sudo"}
	for _, pass := range []bool{true, false} {
		audit := func(cfg sshclient.Config, opts check.Options) (check.Report, error) {
			if cfg.User != "ops" || opts.LoginUser != cfg.User || cfg.Host != "example.org" || cfg.Port != 2222 || cfg.IdentityFile != "id" || !slices.Equal(cfg.KnownHostsFiles, []string{"keys"}) || cfg.DialTimeout != 4*time.Second || cfg.CommandTimeout != 4*time.Second || !opts.NoSudo || !slices.Equal(opts.AllowPublicTCP, []int{80, 443}) {
				t.Fatalf("%+v %+v", cfg, opts)
			}
			return testReport(pass), nil
		}
		var out, diag bytes.Buffer
		code := runCheck(args, &out, &diag, audit)
		if code != 0 && pass || code != 1 && !pass || diag.Len() != 0 || strings.Contains(out.String(), "\033") {
			t.Fatalf("exit %d: %s %s", code, &out, &diag)
		}
		var report map[string]json.RawMessage
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report) != 3 || string(report["host"]) != `"example.org"` || (string(report["passed"]) == "true") != pass {
			t.Fatal(out.String())
		}
		var rows []map[string]any
		if err := json.Unmarshal(report["checks"], &rows); err != nil || len(rows) != 5 {
			t.Fatal(out.String())
		}
		for i, row := range rows {
			if len(row) != 5 || row["id"] != testReport(pass).Checks[i].ID || row["name"] != row["id"] || row["passed"] != (i != 0 || pass) || row["summary"] != "summary" || row["detail"] != "evidence" {
				t.Fatal(row)
			}
		}
		var again bytes.Buffer
		if runCheck(args, &again, &diag, audit) != code || again.String() != out.String() {
			t.Fatal("unstable JSON")
		}
	}
}

func TestCheckHuman(t *testing.T) {
	for _, tc := range []struct {
		code    int
		summary string
	}{{0, "PASS (5/5 checks)"}, {1, "FAIL (4/5 checks)"}} {
		var out, diag bytes.Buffer
		code := runCheck([]string{"root@[2001:db8::1]"}, &out, &diag, func(cfg sshclient.Config, opts check.Options) (check.Report, error) {
			if cfg.User != "root" || opts.LoginUser != cfg.User || cfg.Host != "2001:db8::1" || cfg.Port != 22 || opts.NoSudo {
				t.Fatal(cfg, opts)
			}
			return testReport(tc.code == 0), nil
		})
		if code != tc.code || diag.Len() != 0 || !strings.Contains(out.String(), "Result: "+tc.summary) || !strings.Contains(out.String(), "✓ ssh        evidence") {
			t.Fatalf("%d %s %s", code, &out, &diag)
		}
	}
}

func TestCheckErrors(t *testing.T) {
	for _, args := range [][]string{
		nil, {"--json"}, {"user"}, {"@example.org"}, {"ops@"}, {"ops@example.org@other"}, {"ops@example.org", "extra"}, {"ops@bad\nhost"}, {"ops@[host]"}, {"ops@a..b"},
		{"ops@example.org", "--unknown"}, {"ops@example.org", "--timeout", "0s"}, {"ops@example.org", "--port", "0"}, {"ops@example.org", "--port", "65536"},
		{"ops@example.org", "--allow-public-tcp", "22"}, {"ops@example.org", "--port", "2222", "--allow-public-tcp", "2222"}, {"ops@example.org", "--allow-public-tcp", "bad"},
	} {
		var out, diag bytes.Buffer
		code := runCheck(args, &out, &diag, func(sshclient.Config, check.Options) (check.Report, error) {
			t.Fatalf("attempted connection for %q", args)
			return check.Report{}, nil
		})
		if code != 2 || out.Len() != 0 || diag.Len() == 0 {
			t.Errorf("%q: %d %s %s", args, code, &out, &diag)
		}
	}
	var out, diag bytes.Buffer
	if code := run([]string{"check", "--help"}, &out, &diag); code != 0 || !strings.Contains(out.String(), "--no-sudo") {
		t.Fatal(code, &out, &diag)
	}
	out.Reset()
	if code := run([]string{"check", "--json", "--known-hosts", t.TempDir() + "/absent", "ops@example.org"}, &out, &diag); code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "known_hosts") {
		t.Fatal(code, &out, &diag)
	}
	diag.Reset()
	if code := runCheck([]string{"--json", "ops@example.org"}, &out, &diag, func(sshclient.Config, check.Options) (check.Report, error) {
		return check.Report{}, errors.New("connection lost")
	}); code != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "connection lost") {
		t.Fatal(code, &out, &diag)
	}
}

type failAfter int

func (w *failAfter) Write(p []byte) (int, error) {
	if *w == 0 {
		return 0, io.ErrClosedPipe
	}
	*w--
	return len(p), nil
}

func TestCheckWriteErrors(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		writes failAfter
	}{
		{[]string{"ops@example.org", "--json"}, 0},
		{[]string{"ops@example.org"}, 0},
		{[]string{"ops@example.org"}, 1},
		{[]string{"ops@example.org"}, 6},
	} {
		var diag bytes.Buffer
		code := runCheck(tc.args, &tc.writes, &diag, func(sshclient.Config, check.Options) (check.Report, error) { return testReport(true), nil })
		if code != 2 || !strings.Contains(diag.String(), io.ErrClosedPipe.Error()) {
			t.Fatal(code, &diag)
		}
	}
}
