// Package config reads Fairtail's single-line, flat TOML subset.
package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxSize = 64 << 10

// Load returns only declared keys, with decimal integers and comma-separated ports.
func Load(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("%s: profile exceeds 64 KiB", path)
	}
	values := make(map[string]string)
	for i, line := range strings.Split(string(data), "\n") {
		if err := parseLine(values, strings.TrimSuffix(line, "\r")); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, i+1, err)
		}
	}
	return values, nil
}

func trim(s string) string { return strings.Trim(s, " \t") }

var validKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func parseLine(values map[string]string, line string) error {
	if !utf8.ValidString(line) || strings.ContainsAny(line, "\r\x00") {
		return errors.New("invalid profile text")
	}
	line = trim(line)
	if line == "" || line[0] == '#' {
		return nil
	}
	key, raw, ok := strings.Cut(line, "=")
	key = trim(key)
	if !ok || !validKey.MatchString(key) {
		return errors.New("expected key = value")
	}
	if _, exists := values[key]; exists {
		return fmt.Errorf("duplicate key %q", key)
	}
	raw = trim(raw)
	var value string
	var err error
	switch key {
	case "auth_key":
		return errors.New("inline auth_key is forbidden. Use auth_key_env or auth_key_file instead")
	case "port", "allow_public_tcp":
		raw, _, _ = strings.Cut(raw, "#")
		value, err = numbers(trim(raw), key == "allow_public_tcp")
	case "user", "tag", "admin", "auth_key_env":
		value, err = quoted(raw)
	case "pubkey", "identity", "known_hosts", "auth_key_file":
		value, err = pathValue(raw)
	default:
		return fmt.Errorf("unknown key %q", key)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	values[key] = value
	return nil
}

func pathValue(raw string) (string, error) {
	value, err := quoted(raw)
	if err != nil {
		return "", err
	}
	if value == "" {
		return "", errors.New("path or key cannot be empty")
	}
	if !strings.HasPrefix(value, "~/") {
		return value, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, value[2:]), nil
}

var decimal = regexp.MustCompile(`^[+-]?(0|[1-9][0-9]*)$`)

func numbers(raw string, array bool) (string, error) {
	parts := []string{raw}
	if array {
		if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
			return "", errors.New("expected integer array")
		}
		inner := trim(raw[1 : len(raw)-1])
		if inner == "" {
			return "", nil
		}
		parts = strings.Split(strings.TrimSuffix(inner, ","), ",")
	}
	for i, p := range parts {
		p = trim(p)
		n, err := strconv.Atoi(p)
		if err != nil || !decimal.MatchString(p) {
			return "", errors.New("expected decimal integer")
		}
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ","), nil
}

var errString = errors.New("expected double-quoted string with valid escapes")

func quoted(raw string) (string, error) {
	if !strings.HasPrefix(raw, `"`) {
		return "", errString
	}
	q, err := strconv.QuotedPrefix(raw)
	if err != nil {
		return "", errString
	}
	if rest := trim(raw[len(q):]); rest != "" && rest[0] != '#' {
		return "", errString
	}
	// Exclude Go-only escapes and unescaped control characters.
	for i := 1; i < len(q)-1; i++ {
		if q[i] == '\\' {
			i++
			if !strings.ContainsRune(`"\btnfruU`, rune(q[i])) {
				return "", errString
			}
		} else if (q[i] < 32 && q[i] != '\t') || q[i] == 127 {
			return "", errString
		}
	}
	s, err := strconv.Unquote(q)
	if err != nil {
		return "", errString
	}
	return s, nil
}
