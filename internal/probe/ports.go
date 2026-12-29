package probe

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxExtraPorts bounds how many extra ports one scan may probe, so a typo
// like "1-65535" pasted into a list cannot turn a probe into a port scan.
const MaxExtraPorts = 16

// ParsePorts parses a comma or space separated list of extra ports. 443 and
// 80 are always probed and are dropped from the list; duplicates are
// removed and the result is sorted.
func ParsePorts(s string) ([]int, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	var out []int
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", f)
		}
		if n != 443 && n != 80 && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) > MaxExtraPorts {
		return nil, fmt.Errorf("at most %d extra ports", MaxExtraPorts)
	}
	slices.Sort(out)
	return out, nil
}

// FormatPorts is the inverse of ParsePorts.
func FormatPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
