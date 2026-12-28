package check

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Fairwarn/fairtail/internal/osprofile"
)

// Keep strings and comments opaque so rule comments cannot supply a
// missing table, hook or policy. Rules can contain nested sets and maps.
var nftToken = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|#[^\n]*|[{},;\n]|[^\s{},;"#]+|"`)

// block looks only at direct children of the current scope.
func block(tokens, header []string) []string {
	depth, start := 0, -1
	for i, token := range tokens {
		switch token {
		case "{":
			if depth == 0 && i >= len(header) && slices.Equal(tokens[i-len(header):i], header) {
				start = i + 1
			}
			depth++
		case "}":
			depth--
			if depth == 0 && start >= 0 {
				return tokens[start:i]
			}
		}
	}
	return nil
}

func (a audit) ufwConfig() error {
	text, err := a.optionalConfig("/etc/ufw/ufw.conf")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "ENABLED") && strings.EqualFold(strings.Trim(strings.TrimSpace(value), "'\""), "yes") {
			return errors.New("UFW enabled in /etc/ufw/ufw.conf")
		}
	}
	return nil
}

func (a audit) firewall() (string, error) {
	rules, err := a.privileged("/usr/sbin/nft", "list", "ruleset")
	if err == nil {
		err = firewallPolicy(rules, a.opts.AllowPublicTCP)
	}
	enabled, unitErr := a.read("systemctl", "is-enabled", "nftables.service")
	if unitErr == nil && strings.TrimSpace(enabled) != "enabled" {
		unitErr = fmt.Errorf("nftables.service is %q, not enabled", strings.TrimSpace(enabled))
	}
	return "nftables.service enabled, inet fairtail input and forward policy drop, ufw and firewalld inactive", errors.Join(err, unitErr, a.firewallManagers())
}

func (a audit) firewallManagers() error {
	state, stateErr := osprofile.ActiveState(a.read, "firewalld.service")
	if stateErr == nil && state != "inactive" {
		stateErr = fmt.Errorf("conflicting firewall manager firewalld.service state %q", state)
	}
	return errors.Join(a.ufwConfig(), stateErr)
}

// Preflight rejects conflicts before bootstrap changes any files. The
// caller supplies a privileged reader so protected includes are checked.
func Preflight(read osprofile.Read) error {
	// Fresh cloud images may only get nft during package installation.
	status, err := read("sh", "-c", "test -x /usr/sbin/nft || echo missing")
	if err != nil {
		return fmt.Errorf("check for nft: %w", err)
	}
	if strings.TrimSpace(status) != "missing" {
		err = VerifyNFT(read)
	}
	a := audit{read: read}
	return errors.Join(err, a.firewallManagers(), a.matchBlocks(), a.sshDefaults(), a.failedUnits())
}

// VerifyNFT checks kernel nf_tables support and rejects conflicting UFW rules.
func VerifyNFT(read osprofile.Read) error {
	rules, err := read("/usr/sbin/nft", "list", "ruleset")
	if err != nil {
		return fmt.Errorf("nft and kernel nf_tables support required: %w", err)
	}
	_, err = firewallTokens(rules)
	return err
}

func firewallTokens(output string) ([]string, error) {
	var tokens []string
	for _, token := range nftToken.FindAllString(output, -1) {
		if token == `"` {
			return nil, errors.New("malformed nft ruleset")
		}
		if !strings.HasPrefix(token, "#") {
			tokens = append(tokens, token)
		}
	}
	for i, t := range tokens {
		if t != "{" || i < 2 {
			continue
		}
		if (tokens[i-2] == "chain" || i >= 3 && tokens[i-3] == "table") && strings.HasPrefix(strings.ToLower(strings.Trim(tokens[i-1], `"`)), "ufw") {
			return nil, fmt.Errorf("conflicting UFW table or chain %q", tokens[i-1])
		}
	}
	return tokens, nil
}

func firewallPolicy(output string, allowed []int) error {
	tokens, err := firewallTokens(output)
	if err != nil {
		return err
	}
	table := block(tokens, []string{"table", "inet", "fairtail"})
	if table == nil {
		return errors.New("missing table inet fairtail")
	}
	for i, t := range table {
		if t == "flags" {
			for _, flag := range table[i+1:] {
				if flag == ";" || flag == "\n" {
					break
				}
				if flag == "dormant" {
					return errors.New("table inet fairtail is dormant")
				}
			}
		}
	}
	for _, name := range []string{"input", "forward"} {
		chain := block(table, []string{"chain", name})
		if err := chainPolicy(chain, name, allowed); err != nil {
			return err
		}
	}
	return nil
}

func chainPolicy(chain []string, name string, allowed []int) error {
	// nft separates rules with newlines. Keep statement boundaries so a
	// preceding match cannot make an unconditional accept look restricted.
	var statement []string
	hook, policy := false, false
	for i := 0; i <= len(chain); i++ {
		if i < len(chain) && chain[i] != ";" && chain[i] != "\n" {
			statement = append(statement, chain[i])
			continue
		}
		rule := statement
		statement = nil
		if n := len(rule); n >= 2 && rule[n-2] == "comment" && strings.HasPrefix(rule[n-1], `"`) {
			rule = rule[:n-2]
		}
		if len(rule) == 0 {
			continue
		}
		switch rule[0] {
		case "type":
			if hook || len(rule) < 6 || !slices.Equal(rule[:5], []string{"type", "filter", "hook", name, "priority"}) || slices.Contains(rule, "accept") {
				return fmt.Errorf("invalid inet fairtail %s filter hook", name)
			}
			hook = true
		case "policy":
			if !slices.Equal(rule, []string{"policy", "drop"}) {
				return fmt.Errorf("expected inet fairtail %s policy drop", name)
			}
			policy = true
		default:
			if !safeRule(rule, name, allowed) {
				return fmt.Errorf("unexpected inet fairtail %s rule %q", name, strings.Join(rule, " "))
			}
		}
	}
	if !hook || !policy {
		return fmt.Errorf("missing inet fairtail %s filter hook or drop policy", name)
	}
	return nil
}

// Accept only the forms produced for the baseline. Unknown verdicts,
// including jumps and verdict maps, cannot establish default deny.
func safeRule(rule []string, chain string, allowed []int) bool {
	verdict := rule[len(rule)-1]
	match := rule[:len(rule)-1]
	if verdict == "drop" || verdict == "reject" {
		for _, word := range match {
			switch word {
			case "accept", "jump", "goto", "vmap", "queue":
				return false
			}
		}
		return true
	}
	if verdict != "accept" || chain != "input" {
		return false
	}
	if slices.Equal(match, []string{"ip6", "saddr", "fe80::/10", "udp", "dport", "546"}) {
		return true
	}
	if len(match) >= 1 && match[0] == "meta" {
		match = match[1:]
	}
	if len(match) < 2 {
		return false
	}
	var valid func(string) bool
	var values []string
	switch {
	case match[0] == "iifname" || match[0] == "iif":
		values = match[1:]
		valid = func(v string) bool { return v == `"lo"` || v == `"tailscale0"` }
	case match[0] == "ct" && match[1] == "state":
		values = match[2:]
		valid = func(v string) bool { return v == "established" || v == "related" }
	case match[0] == "l4proto" || match[0] == "ip" && match[1] == "protocol" || match[0] == "ip6" && match[1] == "nexthdr":
		values = match[1:]
		if match[0] != "l4proto" {
			values = match[2:]
		}
		valid = func(v string) bool { return v == "icmp" || v == "ipv6-icmp" || v == "icmpv6" }
	case match[0] == "tcp" && match[1] == "dport":
		values = match[2:]
		valid = func(v string) bool {
			n, err := strconv.ParseUint(v, 10, 16)
			return err == nil && n > 0 && n != 22 && slices.Contains(allowed, int(n))
		}
	default:
		return false
	}
	if len(values) >= 2 && values[0] == "{" && values[len(values)-1] == "}" {
		values = values[1 : len(values)-1]
	}
	if len(values)%2 == 0 {
		return false
	}
	for i, value := range values {
		if i%2 == 0 && !valid(value) || i%2 == 1 && value != "," {
			return false
		}
	}
	return true
}
