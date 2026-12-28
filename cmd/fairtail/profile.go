package main

import (
	"flag"
	"strings"

	"github.com/Fairwarn/fairtail/internal/config"
)

// Apply defaults through the same setters as CLI flags, including repeated ports.
func applyProfile(fs *flag.FlagSet) error {
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !explicit["config"] {
		return nil
	}
	values, err := config.Load(fs.Lookup("config").Value.String())
	if err != nil {
		return err
	}
	if explicit["initial-host-key-file"] {
		explicit["known-hosts"] = true
	}
	if explicit["auth-key-env"] || explicit["auth-key-file"] {
		explicit["auth-key-env"] = true
		explicit["auth-key-file"] = true
	}
	for key, value := range values {
		name := strings.ReplaceAll(key, "_", "-")
		if explicit[name] || fs.Lookup(name) == nil {
			continue
		}
		if fs.Name() == "plan" && name == "identity" {
			continue
		}
		if name == "allow-public-tcp" && value == "" {
			continue
		}
		if err := fs.Set(name, value); err != nil {
			return err
		}
	}
	return nil
}
