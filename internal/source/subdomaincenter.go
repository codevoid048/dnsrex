package source

import (
	"context"
	"net/url"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// SubdomainCenter queries api.subdomain.center. Without a key it answers
// with one capped sample, so there is nothing to page through. The free
// service is often busy and answers 503; the client retries those.
type SubdomainCenter struct {
	Client  *fetch.Client
	BaseURL string // tests only
}

func (s *SubdomainCenter) Name() string { return "subdomain-center" }

func (s *SubdomainCenter) Run(ctx context.Context, domain string, emit func(Finding)) error {
	base := s.BaseURL
	if base == "" {
		base = "https://api.subdomain.center/"
	}
	q := url.Values{}
	q.Set("domain", domain)
	q.Set("engine", "cuttlefish")
	b, err := s.Client.Get(ctx, fetch.Request{URL: base + "?" + q.Encode(), MaxBytes: 16 << 20})
	if err != nil {
		return err
	}
	out, err := parseNames(b, s.Name())
	if err != nil {
		return err
	}
	for _, f := range out {
		emit(f)
	}
	return nil
}
