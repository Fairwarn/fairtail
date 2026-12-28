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
	info, err := os.Stdout.Stat()
	return UI{out, enabled(err == nil && info.Mode()&os.ModeCharDevice != 0)}
}

func enabled(terminal bool) bool {
	_, disabled := os.LookupEnv("NO_COLOR")
	return terminal && !disabled && os.Getenv("TERM") != "dumb"
}

func (u UI) style(code, s string) string {
	if !u.color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (u UI) Header(s string)        { fmt.Fprintln(u.out, u.style("1", s)) }
func (u UI) FileHeader(path string) { fmt.Fprintln(u.out, "\n"+u.style("2;37", "--- "+path+" ---")) }
func (u UI) Note(s string)          { fmt.Fprintln(u.out, u.style("2;37", s)) }
func (u UI) Step(s string)          { fmt.Fprintln(u.out, u.style("32", "✓"), s) }
func (u UI) Warn(s string)          { fmt.Fprintln(u.out, u.style("33", "!"), s) }
func (u UI) Error(s string)         { fmt.Fprintln(u.out, u.style("31", "✗"), s) }
func (u UI) CheckRow(s string, ok bool) {
	if ok {
		u.Step(s)
	} else {
		u.Error(s)
	}
}
