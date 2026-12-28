// Package ui formats terminal output without styling redirected previews.
package ui

import (
	"fmt"
	"io"
	"os"
)

type UI struct {
	out   io.Writer
	color bool
}

func New(out io.Writer) UI {
	f, ok := out.(*os.File)
	if !ok || f.Name() == os.DevNull {
		return UI{out: out}
	}
	info, err := f.Stat()
	return UI{out, enabled(err == nil && info.Mode()&os.ModeCharDevice != 0)}
}

func enabled(terminal bool) bool {
	disabled := os.Getenv("NO_COLOR") != ""
	return terminal && !disabled && os.Getenv("TERM") != "dumb"
}

func (u UI) style(code, s string) string {
	if !u.color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (u UI) Header(s string) error {
	_, err := fmt.Fprintln(u.out, u.style("1", s))
	return err
}
func (u UI) FileHeader(path string) error {
	_, err := fmt.Fprintln(u.out, "\n"+u.style("2;37", "--- "+path+" ---"))
	return err
}
func (u UI) Note(s string) error {
	_, err := fmt.Fprintln(u.out, u.style("2;37", s))
	return err
}
func (u UI) Step(s string)  { u.CheckRow(s, true) }
func (u UI) Warn(s string)  { fmt.Fprintln(u.out, u.style("33", "!"), s) }
func (u UI) Error(s string) { u.CheckRow(s, false) }
func (u UI) CheckRow(s string, ok bool) error {
	mark := u.style("31", "✗")
	if ok {
		mark = u.style("32", "✓")
	}
	_, err := fmt.Fprintln(u.out, mark, s)
	return err
}
