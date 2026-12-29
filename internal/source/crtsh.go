package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// CrtSh queries crt.sh. Unofficial API with no SLA: under load it answers
// 502 for a while, then succeeds, so it gets more retries than other
// sources (about a minute of backoff). Includes expired certificates.
type CrtSh struct {
	Client *fetch.Client
}

func (s *CrtSh) Name() string { return "crtsh" }

func (s *CrtSh) Run(ctx context.Context, domain string, emit func(Finding)) error {
	u := "https://crt.sh/?output=json&deduplicate=Y&q=" + url.QueryEscape(domain)
	const retries = 6
	b, err := s.Client.Get(ctx, fetch.Request{URL: u, MaxBytes: 128 << 20, Retries: retries})
	var se *fetch.StatusError
	if errors.As(err, &se) && se.Code >= 500 {
		return fmt.Errorf("crt.sh is overloaded (HTTP %d after %d tries), try again later", se.Code, retries+1)
	}
	if err != nil {
		return err
	}
	out, err := ParseCrtSh(b)
	if err != nil {
		return err
	}
	for _, f := range out {
		emit(f)
	}
	return nil
}

type crtshEntry struct {
	IssuerName string `json:"issuer_name"`
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
	NotAfter   string `json:"not_after"`
}

// ParseCrtSh decodes a crt.sh JSON response. name_value holds one or more
// names separated by newlines.
func ParseCrtSh(b []byte) ([]Finding, error) {
	var entries []crtshEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("crtsh: decode: %w", err)
	}
	var out []Finding
	for _, e := range entries {
		meta := &CertMeta{
			Issuer:    e.IssuerName,
			NotBefore: parseCrtShTime(e.NotBefore),
			NotAfter:  parseCrtShTime(e.NotAfter),
		}
		seen := map[string]bool{}
		for _, n := range append(strings.Split(e.NameValue, "\n"), e.CommonName) {
			n = strings.TrimSpace(n)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, Finding{Name: n, Source: "crtsh", Cert: meta})
		}
	}
	return out, nil
}

func parseCrtShTime(s string) time.Time {
	t, err := time.Parse("2006-01-02T15:04:05", s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
