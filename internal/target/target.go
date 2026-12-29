// Package target validates the user's input domain and normalises names
// found by discovery sources so that scope checks and dedupe are exact.
package target

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// idnaProfile converts to ASCII with registration-grade checks (STD3 rules,
// hyphen rules, bidi). Discovered names use a looser profile because CT logs
// legitimately contain underscores (e.g. _dmarc, service records).
var (
	inputProfile = idna.New(
		idna.MapForLookup(),
		idna.Transitional(false),
		idna.StrictDomainName(true),
		idna.BidiRule(),
		idna.ValidateLabels(true),
	)
	foundProfile = idna.New(
		idna.MapForLookup(),
		idna.Transitional(false),
		idna.StrictDomainName(false),
		idna.ValidateLabels(true),
	)
)

// Domain is a validated scan target.
type Domain struct {
	Name        string // ASCII, lowercase, no trailing dot
	Registrable string // eTLD+1, e.g. example.co.uk
	Suffix      string // public suffix, e.g. co.uk
	ICANN       bool   // suffix is ICANN-managed, not a private PSL entry
}

// ParseInput validates user input. It accepts a bare domain, optionally with
// a trailing dot, and rejects IPs, URLs, paths, ports and public suffixes.
func ParseInput(raw string) (Domain, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Domain{}, errors.New("empty domain")
	}
	if strings.ContainsAny(s, "/:@?#[] \t") {
		return Domain{}, fmt.Errorf("%q is not a bare domain (no scheme, port, path or spaces)", raw)
	}
	s = strings.TrimSuffix(s, ".")
	if _, err := netip.ParseAddr(s); err == nil {
		return Domain{}, fmt.Errorf("%q is an IP address, a domain is required", raw)
	}
	ascii, err := inputProfile.ToASCII(s)
	if err != nil {
		return Domain{}, fmt.Errorf("invalid domain %q: %v", raw, err)
	}
	ascii = strings.ToLower(ascii)
	if err := checkLength(ascii); err != nil {
		return Domain{}, err
	}
	if !strings.Contains(ascii, ".") {
		return Domain{}, fmt.Errorf("%q has no TLD", raw)
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(ascii)
	if err != nil {
		return Domain{}, fmt.Errorf("%q is a public suffix, not a registrable domain", raw)
	}
	suffix, icann := publicsuffix.PublicSuffix(ascii)
	return Domain{Name: ascii, Registrable: reg, Suffix: suffix, ICANN: icann}, nil
}

func checkLength(name string) error {
	if len(name) > 253 {
		return fmt.Errorf("domain longer than 253 characters")
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" {
			return fmt.Errorf("empty label in %q", name)
		}
		if len(l) > 63 {
			return fmt.Errorf("label %q longer than 63 characters", l)
		}
	}
	return nil
}

// Found is a normalised discovered name.
type Found struct {
	Name     string // ASCII, lowercase, wildcard prefix removed
	Wildcard bool   // the source listed it as *.name
}

// NormaliseFound cleans a raw name from an untrusted source. ok is false
// for anything that is not a syntactically valid hostname.
func NormaliseFound(raw string) (Found, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	var f Found
	if strings.HasPrefix(s, "*.") {
		f.Wildcard = true
		s = s[2:]
	}
	if s == "" || strings.ContainsAny(s, "*@/: \t\r\n") {
		return Found{}, false
	}
	ascii, err := foundProfile.ToASCII(s)
	if err != nil {
		return Found{}, false
	}
	ascii = strings.ToLower(ascii)
	if checkLength(ascii) != nil || !validChars(ascii) {
		return Found{}, false
	}
	f.Name = ascii
	return f, true
}

// validChars allows LDH plus underscore. Anything else (control bytes,
// escapes) never reaches the rest of the pipeline.
func validChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		default:
			return false
		}
	}
	return true
}

// InScope reports whether name equals root or is a subdomain of it. Both
// must already be normalised.
func InScope(name, root string) bool {
	return name == root || strings.HasSuffix(name, "."+root)
}

// Parents returns the ancestors of name strictly between name and root,
// most specific first. For a.b.example.com with root example.com it returns
// [b.example.com, example.com]. Root itself is included last.
func Parents(name, root string) []string {
	if !InScope(name, root) || name == root {
		return nil
	}
	var out []string
	rest := name
	for {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			break
		}
		rest = rest[i+1:]
		out = append(out, rest)
		if rest == root {
			break
		}
	}
	return out
}
