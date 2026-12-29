package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// CertSpotter queries the SSLMate Cert Spotter issuances API. Unexpired
// certificates only. Works without a key at a low rate limit.
type CertSpotter struct {
	Client   *fetch.Client
	APIKey   string
	MaxPages int    // 0 means 50
	BaseURL  string // tests only
}

func (s *CertSpotter) Name() string { return "certspotter" }

type csIssuance struct {
	ID        string          `json:"id"`
	DNSNames  []string        `json:"dns_names"`
	NotBefore time.Time       `json:"not_before"`
	NotAfter  time.Time       `json:"not_after"`
	Issuer    json.RawMessage `json:"issuer"`
}

type csIssuer struct {
	FriendlyName string `json:"friendly_name"`
	Name         string `json:"name"`
}

func (s *CertSpotter) Run(ctx context.Context, domain string, emit func(Finding)) error {
	base := s.BaseURL
	if base == "" {
		base = "https://api.certspotter.com/v1/issuances"
	}
	pages := s.MaxPages
	if pages <= 0 {
		pages = 50
	}
	headers := map[string]string{}
	if s.APIKey != "" {
		headers["Authorization"] = "Bearer " + s.APIKey
	}
	after := ""
	for page := 0; page < pages; page++ {
		q := url.Values{}
		q.Set("domain", domain)
		q.Set("include_subdomains", "true")
		q.Add("expand", "dns_names")
		q.Add("expand", "issuer")
		if after != "" {
			q.Set("after", after)
		}
		b, err := s.Client.Get(ctx, fetch.Request{URL: base + "?" + q.Encode(), Headers: headers, MaxBytes: 16 << 20})
		if err != nil {
			if page > 0 {
				return fmt.Errorf("page %d: %w (earlier pages kept)", page+1, err)
			}
			return err
		}
		items, last, err := ParseCertSpotter(b)
		if err != nil {
			return err
		}
		for _, f := range items {
			emit(f)
		}
		if last == "" || last == after {
			return nil
		}
		after = last
	}
	return nil
}

// ParseCertSpotter decodes one page and returns the id to pass as `after`
// for the next page (empty when the page was empty).
func ParseCertSpotter(b []byte) ([]Finding, string, error) {
	var items []csIssuance
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, "", fmt.Errorf("certspotter: decode: %w", err)
	}
	var out []Finding
	last := ""
	for _, it := range items {
		last = it.ID
		meta := &CertMeta{NotBefore: it.NotBefore.UTC(), NotAfter: it.NotAfter.UTC()}
		var iss csIssuer
		if len(it.Issuer) > 0 && json.Unmarshal(it.Issuer, &iss) == nil {
			meta.Issuer = iss.Name
			if meta.Issuer == "" {
				meta.Issuer = iss.FriendlyName
			}
		}
		for _, n := range it.DNSNames {
			out = append(out, Finding{Name: n, Source: "certspotter", Cert: meta})
		}
	}
	return out, last, nil
}
