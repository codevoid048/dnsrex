package source

import (
	"context"
	"net/url"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// Anubis queries the AnubisDB subdomain database. No key needed.
type Anubis struct {
	Client  *fetch.Client
	BaseURL string // tests only
}

func (s *Anubis) Name() string { return "anubis" }

func (s *Anubis) Run(ctx context.Context, domain string, emit func(Finding)) error {
	base := s.BaseURL
	if base == "" {
		base = "https://anubisdb.com/anubis/subdomains/"
	}
	b, err := s.Client.Get(ctx, fetch.Request{URL: base + url.PathEscape(domain), MaxBytes: 16 << 20})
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
