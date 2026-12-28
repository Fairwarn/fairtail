package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Fairwarn/fairtail/internal/render"
)

func writePlan(out io.Writer, dir string, files []render.File) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for _, file := range files {
		name := filepath.Base(file.Path)
		switch file.Path {
		case "/etc/sysctl.d/99-fairtail.conf":
			name = "99-fairtail-sysctl.conf"
		case "/etc/systemd/resolved.conf.d/99-fairtail.conf":
			name = "99-fairtail-resolved.conf"
		}
		path := filepath.Join(dir, name)
		if err := writeArtifact(path, file.Content); err != nil {
			return err
		}
		if _, err := fmt.Fprintln(out, path); err != nil {
			return err
		}
	}
	return nil
}

func writeArtifact(path, content string) error {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite symlink or special file %s", path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fairtail-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(content); err == nil {
		err = tmp.Chmod(0644)
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), path)
}
