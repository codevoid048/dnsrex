package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// ShodanCT queries Shodan's CT hostname index. No key needed.
type ShodanCT struct {
	Client *fetch.Client
}

func (s *ShodanCT) Name() string { return "shodan-ct" }

func (s *ShodanCT) Run(ctx context.Context, domain string, emit func(Finding)) error {
	u := "https://ctl.shodan.io/api/v1/domain/" + url.PathEscape(domain) + "/hostnames"
	b, err := s.Client.Get(ctx, fetch.Request{URL: u, MaxBytes: 32 << 20})
	if err != nil {
		return err
	}
	out, err := ParseShodanCT(b)
	if err != nil {
		return err
	}
	for _, f := range out {
		emit(f)
	}
	return nil
}

// ParseShodanCT decodes a JSON array of hostnames.
func ParseShodanCT(b []byte) ([]Finding, error) {
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return nil, fmt.Errorf("shodan-ct: decode: %w", err)
	}
	out := make([]Finding, 0, len(names))
	for _, n := range names {
		out = append(out, Finding{Name: n, Source: "shodan-ct"})
	}
	return out, nil
}
