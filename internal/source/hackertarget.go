package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/codevoid048/dnsrex/internal/fetch"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// HackerTarget queries the HackerTarget host search, built from passive DNS
// data. Works without a key up to a small daily limit; a key raises it.
type HackerTarget struct {
	Client  *fetch.Client
	APIKey  string
	BaseURL string // tests only
}

func (s *HackerTarget) Name() string { return "hackertarget" }

func (s *HackerTarget) Run(ctx context.Context, domain string, emit func(Finding)) error {
	base := s.BaseURL
	if base == "" {
		base = "https://api.hackertarget.com/hostsearch/"
	}
	q := url.Values{}
	q.Set("q", domain)
	if s.APIKey != "" {
		q.Set("apikey", s.APIKey) // errors and logs drop the query string
	}
	b, err := s.Client.Get(ctx, fetch.Request{URL: base + "?" + q.Encode(), MaxBytes: 16 << 20})
	if err != nil {
		return err
	}
	out, err := ParseHackerTarget(b)
	if err != nil {
		return err
	}
	for _, f := range out {
		emit(f)
	}
	return nil
}

// ParseHackerTarget reads "host,ip" lines. The API reports problems such as
// an exhausted daily quota as a plain text line with status 200. It answers
// "error invalid host" when it has no data for a domain, which is an empty
// result, not a failure.
func ParseHackerTarget(b []byte) ([]Finding, error) {
	text := strings.TrimSpace(string(b))
	if strings.HasPrefix(text, "<") {
		return nil, errors.New("hackertarget: got an HTML page instead of results")
	}
	var out []Finding
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		host, _, ok := strings.Cut(line, ",")
		if !ok {
			low := strings.ToLower(line)
			switch {
			case low == "error invalid host":
				return nil, nil
			case strings.HasPrefix(low, "error"), strings.HasPrefix(low, "api count exceeded"):
				return nil, fmt.Errorf("hackertarget: %s", textsafe.Clean(line, 120))
			}
			continue
		}
		if host != "" {
			out = append(out, Finding{Name: host, Source: "hackertarget"})
		}
	}
	return out, nil
}
