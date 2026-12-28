package ui

import (
	"os"
	"strings"
	"testing"
)

func TestColor(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	if enabled(true) {
		t.Fatal("NO_COLOR ignored")
	}
	t.Setenv("NO_COLOR", "")
	if !enabled(true) {
		t.Fatal("empty NO_COLOR disabled styling")
	}
	if err := os.Unsetenv("NO_COLOR"); err != nil {
		t.Fatal(err)
	}
	if enabled(false) || !enabled(true) {
		t.Fatal("terminal detection ignored")
	}
	t.Setenv("TERM", "dumb")
	if enabled(true) {
		t.Fatal("dumb terminal styled")
	}
}

func TestOutput(t *testing.T) {
	for _, color := range []bool{false, true} {
		var b strings.Builder
		u := UI{&b, color}
		u.Header("Plan")
		u.FileHeader("/file")
		u.Note("note")
		u.CheckRow("ok", true)
		u.Warn("warn")
		u.CheckRow("failed", false)
		if !color && b.String() != "Plan\n\n--- /file ---\nnote\n✓ ok\n! warn\n✗ failed\n" {
			t.Errorf("%q", b.String())
		}
		for _, code := range []string{"1", "2;37", "32", "33", "31", "0"} {
			if strings.Contains(b.String(), "\033["+code+"m") != color {
				t.Errorf("code %s in %q", code, b.String())
			}
		}
	}
}

func TestWriterDetection(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if New(null).color || New(&strings.Builder{}).color {
		t.Fatal("styled redirected writer")
	}
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		want := info.Mode()&os.ModeCharDevice != 0 && f.Name() != os.DevNull
		if New(f).color != want {
			t.Errorf("wrong detection for %s", f.Name())
		}
	}
}
