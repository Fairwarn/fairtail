package up

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const link = "https://login.tailscale.com/a/Az_09-"

func TestLoginLines(t *testing.T) {
	for _, line := range []string{"http://login.tailscale.com/a/a", "https://login.tailscale.com.evil/a/a", "https://login.tailscale.com/b/a", link + "?next=evil", link + "/evil", link + "#more", "\x1b[32m " + link, link + "\rtext", link + "\x00", "evil" + link, strings.Repeat(" ", 9000) + link} {
		l := loginLines{show: func(url string) { t.Errorf("accepted %q", url) }}
		io.WriteString(&l, line+"\n")
	}
	for i := range len(link) {
		got := ""
		l := loginLines{show: func(url string) { got = url }}
		io.WriteString(&l, "Visit:\t"+link[:i])
		if got != "" {
			t.Fatal("premature link")
		}
		io.WriteString(&l, link[i:]+" now\n")
		if got != link {
			t.Fatal(i, got)
		}
	}
}

func (s *session) RunStream(ctx context.Context, stdout, stderr io.Writer, args ...string) error {
	r, err := s.Run(ctx, args...)
	io.WriteString(stderr, r.Stdout)
	io.WriteString(stdout, r.Stdout)
	return err
}

func TestBrowserJoin(t *testing.T) {
	for _, tag := range []string{"", "tag:web"} {
		m := newHost(t)
		t.Setenv("FAIRTAIL_TS_AUTHKEY", "")
		m.opts.AllowBrowser = true
		m.opts.Tag = tag
		wantLinks := 0
		m.opts.SSH.CommandTimeout = time.Minute
		cmd := "tailscale up --timeout=5m0s"
		if tag != "" {
			wantLinks = 1
			cmd += " --advertise-tags=" + tag
			m.output[cmd] = "ignored\n\t" + link + "\n"
		}
		out := m.run("")
		m.sequence(cmd, "tailscale ip -4", probe, arm, applyNFT, stop)
		if strings.Contains(strings.Join(m.log, " "), "--auth-key") || strings.Contains(out, "ignored") || strings.Count(out, link) != wantLinks || strings.Count(out, "Tailscale admin console") != wantLinks {
			t.Fatal(out)
		}
	}
}

func TestSudoBrowserJoin(t *testing.T) {
	m := newHost(t)
	t.Setenv("FAIRTAIL_TS_AUTHKEY", "")
	m.opts.AllowBrowser = true
	m.opts.SSH.User, m.loginUID = "debian", 1000
	m.run("")
	m.sequence("1 sudo -n -- tailscale up --timeout=5m0s --advertise-tags=tag:web", probe, arm, stop)
	m.forbid("--auth-key", "secret ")
}

func TestFinish(t *testing.T) {
	var out bytes.Buffer
	b := bootstrap{out: &out}
	b.SSH.Host = "*bad ?host!"
	b.User = "ops"
	b.config.IP = ip
	b.SSH.Port = 2200
	b.tailSSH.IdentityFile = "/home/a b/key"
	if err := b.finish(); err != nil {
		t.Fatal(err)
	}
	want := "ssh -p 2200 -i '/home/a b/key' ops@" + ip + "\n\n# ~/.ssh/config\nHost bad-host\n    HostName " + ip + "\n    User ops\n    Port 2200\n    IdentityFile \"/home/a b/key\"\n\n"
	if out.String() != want {
		t.Fatal(out.String())
	}
}

func TestDefaultIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	var out bytes.Buffer
	b := bootstrap{out: &out}
	b.SSH.Host = "vps.example"
	b.User = "ops"
	b.config.IP = ip
	b.SSH.Port = 22
	b.tailSSH.IdentityFile = home + "/.ssh/id_ed25519"
	if err := b.finish(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "ssh ops@"+ip+"\n") || strings.Contains(out.String(), "Port ") || !strings.Contains(out.String(), "IdentityFile "+b.tailSSH.IdentityFile) {
		t.Fatal(out.String())
	}
}

type interruptedLogin struct {
	*session
	err error
}

func (r interruptedLogin) RunStream(ctx context.Context, out, diag io.Writer, args ...string) error {
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) < 6*time.Minute || strings.Join(args, " ") != "tailscale up --timeout=7m0s" {
		r.t.Fatal(args, deadline)
	}
	io.WriteString(diag, link)
	return r.err
}

func TestInterruptedLogin(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, errors.New("lost connection")} {
		var out bytes.Buffer
		b := bootstrap{out: &out}
		b.SSH.CommandTimeout = 7 * time.Minute
		b.host.runner = interruptedLogin{&session{machine: newHost(t)}, cause}
		err := b.browserLogin(t.Context())
		if err == nil || out.Len() != 0 {
			t.Fatal(err, out.String())
		}
		if cause == context.DeadlineExceeded && (!errors.Is(err, cause) || !strings.Contains(err.Error(), "timed out")) {
			t.Fatal(err)
		}
	}
}

func TestRelativeIdentity(t *testing.T) {
	var out bytes.Buffer
	b := bootstrap{out: &out}
	b.tailSSH.IdentityFile = "keys/id"
	path, err := filepath.Abs("keys/id")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.finish(); err != nil || !strings.Contains(out.String(), "IdentityFile "+path+"\n") {
		t.Fatal(err, out.String())
	}
}
