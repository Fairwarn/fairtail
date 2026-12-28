package check

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

func (a audit) sshDefaults() error {
	text, err := a.optionalConfig("/etc/default/ssh")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(text, "\n") {
		key, value, ok := strings.Cut(line, "=")
		fields := strings.Fields(key)
		if !ok || !(slices.Equal(fields, []string{"SSHD_OPTS"}) || slices.Equal(fields, []string{"export", "SSHD_OPTS"})) {
			continue
		}
		// Never source the defaults or echo option values into the report.
		switch strings.TrimSpace(value) {
		case "", `""`, "''":
		default:
			return errors.New("non-empty SSHD_OPTS in /etc/default/ssh may override the audited configuration")
		}
	}
	return nil
}

// Two connection contexts cannot cover arbitrary Match criteria. Inspect
// the main file, all packaged drop-ins and the files they include.
func (a audit) matchBlocks() error {
	pending := []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf"}
	expanded, scanned := make(map[string]bool), make(map[string]bool)
	for len(pending) > 0 {
		pattern := pending[0]
		pending = pending[1:]
		if expanded[pattern] {
			continue
		}
		expanded[pattern] = true
		files, err := a.includeFiles(pattern)
		if err != nil {
			return err
		}
		for _, file := range files {
			if scanned[file] {
				continue
			}
			scanned[file] = true
			text, err := a.readConfig(file)
			if err != nil {
				return err
			}
			includes, err := sshIncludes(text)
			if err != nil {
				return fmt.Errorf("%q: %w", file, err)
			}
			pending = append(pending, includes...)
		}
	}
	return nil
}

func sshIncludes(text string) ([]string, error) {
	var patterns []string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		end := strings.IndexAny(line, " \t=")
		if end < 0 {
			end = len(line)
		}
		key := strings.Trim(line[:end], `"'`)
		switch strings.ToLower(key) {
		case "match":
			return nil, errors.New("unsupported Match block")
		case "include":
			args := strings.TrimPrefix(strings.TrimSpace(line[end:]), "=")
			paths, err := includePatterns(args)
			if err != nil {
				return nil, err
			}
			patterns = append(patterns, paths...)
		}
	}
	return patterns, nil
}

// Include accepts multiple quoted or unquoted patterns. Split on unquoted
// whitespace without evaluating shell expansions.
func includePatterns(args string) ([]string, error) {
	var patterns []string
	for {
		args = strings.TrimSpace(args)
		if args == "" || args[0] == '#' {
			break
		}
		var word strings.Builder
		var quote byte
		for len(args) > 0 {
			c := args[0]
			args = args[1:]
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			switch {
			case c == '\\':
				if len(args) == 0 {
					return nil, errors.New("incomplete escape in SSH Include")
				}
				word.WriteByte(args[0])
				args = args[1:]
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
			case quote != 0 && c == quote:
				quote = 0
			default:
				word.WriteByte(c)
			}
		}
		if quote != 0 || word.Len() == 0 {
			return nil, errors.New("invalid SSH Include")
		}
		patterns = append(patterns, word.String())
	}
	if len(patterns) == 0 {
		return nil, errors.New("missing SSH Include path")
	}
	return patterns, nil
}

// Expand one path component at a time on the host, using find's -name
// argument. The shell never evaluates any configuration text. Relative
// sshd includes always start at /etc/ssh, even inside another include.
func (a audit) includeFiles(pattern string) ([]string, error) {
	if !path.IsAbs(pattern) {
		pattern = "/etc/ssh/" + pattern
	}
	paths := []string{""}
	parts := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	for i, part := range parts {
		if !strings.ContainsAny(part, "*?[") {
			for j := range paths {
				paths[j] += "/" + part
			}
			continue
		}
		var matches []string
		for _, dir := range paths {
			if dir == "" {
				dir = "/"
			}
			args := []string{"find", "-H", dir, "-mindepth", "1", "-maxdepth", "1", "-name", part}
			if i < len(parts)-1 {
				args = append(args, "-xtype", "d")
			}
			names, err := a.read(append(args, "-print0")...)
			if err != nil {
				return nil, err
			}
			for names != "" {
				name, rest, ok := strings.Cut(names, "\x00")
				if !ok || path.Dir(name) != path.Clean(dir) {
					return nil, errors.New("invalid SSH include listing")
				}
				names = rest
				if !strings.HasPrefix(part, ".") && strings.HasPrefix(path.Base(name), ".") {
					continue
				}
				matches = append(matches, name)
			}
		}
		paths = matches
	}
	slices.Sort(paths)
	return paths, nil
}
