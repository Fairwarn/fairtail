package check

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Keep strings and comments opaque so rule comments cannot supply a
// missing table, hook or policy. Rules can contain nested sets and maps.
var nftToken = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|#[^\n]*|[{};]|[^\s{};"#]+|"`)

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

func firewallPolicy(output string) error {
	var tokens []string
	for _, token := range nftToken.FindAllString(output, -1) {
		if token == `"` {
			return errors.New("malformed nft ruleset")
		}
		if !strings.HasPrefix(token, "#") {
			tokens = append(tokens, token)
		}
	}
	table := block(tokens, []string{"table", "inet", "fairtail"})
	if table == nil {
		return errors.New("missing table inet fairtail")
	}
	if len(table) >= 2 && table[0] == "flags" && table[1] == "dormant" {
		return errors.New("table inet fairtail is dormant")
	}
	for _, name := range []string{"input", "forward"} {
		chain := block(table, []string{"chain", name})
		// nft prints a base chain declaration before its rules. Requiring
		// the matching hook excludes ordinary chains with the same name.
		end := slices.Index(chain, ";")
		if end < 6 || !slices.Equal(chain[:5], []string{"type", "filter", "hook", name, "priority"}) {
			return fmt.Errorf("missing inet fairtail %s filter hook", name)
		}
		if len(chain) < end+4 || !slices.Equal(chain[end+1:end+4], []string{"policy", "drop", ";"}) {
			return fmt.Errorf("expected inet fairtail %s policy drop", name)
		}
	}
	return nil
}
