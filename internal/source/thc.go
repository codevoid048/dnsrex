package source

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// THC queries the subdomain index at ip.thc.org, a free service that pages
// its results with an opaque token. No key needed.
type THC struct {
	Client   *fetch.Client
	MaxPages int    // 0 means 20 (20,000 names)
	BaseURL  string // tests only
}

func (s *THC) Name() string { return "thc" }

type thcRequest struct {
	Domain    string `json:"domain"`
	PageState string `json:"page_state"`
	Limit     int    `json:"limit"`
}

type thcResponse struct {
	Domains []struct {
		Domain string `json:"domain"`
	} `json:"domains"`
	NextPageState string `json:"next_page_state"`
}

func (s *THC) Run(ctx context.Context, domain string, emit func(Finding)) error {
	base := s.BaseURL
	if base == "" {
		base = "https://ip.thc.org/api/v1/lookup/subdomains"
	}
	pages := s.MaxPages
	if pages <= 0 {
		pages = 20
	}
	state := ""
	for page := 0; page < pages; page++ {
		body, err := json.Marshal(thcRequest{Domain: domain, PageState: state, Limit: 1000})
		if err != nil {
			return err
		}
		b, err := s.Client.Get(ctx, fetch.Request{URL: base, Body: body, Headers: map[string]string{"Content-Type": "application/json"}, MaxBytes: 16 << 20})
		if err != nil {
			if page > 0 {
				return fmt.Errorf("page %d: %w (earlier pages kept)", page+1, err)
			}
			return err
		}
		items, next, err := ParseTHC(b)
		if err != nil {
			return err
		}
		for _, f := range items {
			emit(f)
		}
		if next == "" || next == state {
			return nil
		}
		state = next
	}
	return nil
}

// ParseTHC decodes one page and returns the token for the next one.
func ParseTHC(b []byte) ([]Finding, string, error) {
	var r thcResponse
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, "", fmt.Errorf("thc: decode: %w", err)
	}
	out := make([]Finding, 0, len(r.Domains))
	for _, d := range r.Domains {
		out = append(out, Finding{Name: d.Domain, Source: "thc"})
	}
	return out, r.NextPageState, nil
}
