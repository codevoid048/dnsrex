package source

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

// Wayback lists hostnames from URLs the Internet Archive has captured under
// the domain. Old captures often name hosts that appear nowhere else
// anymore. No key needed.
type Wayback struct {
	Client  *fetch.Client
	Limit   int    // captured URLs to read, 0 means 200,000
	BaseURL string // tests only
}

func (s *Wayback) Name() string { return "wayback" }

func (s *Wayback) Run(ctx context.Context, domain string, emit func(Finding)) error {
	base := s.BaseURL
	if base == "" {
		base = "https://web.archive.org/cdx/search/cdx"
	}
	limit := s.Limit
	if limit <= 0 {
		limit = 200_000
	}
	q := url.Values{}
	q.Set("url", "*."+domain+"/*")
	q.Set("output", "txt")
	q.Set("fl", "original")
	q.Set("collapse", "urlkey")
	q.Set("limit", strconv.Itoa(limit))
	b, err := s.Client.Get(ctx, fetch.Request{URL: base + "?" + q.Encode(), MaxBytes: 64 << 20})
	if err != nil {
		return err
	}
	for _, f := range ParseWayback(b) {
		emit(f)
	}
	return nil
}

// ParseWayback takes one captured URL per line and returns each distinct
// hostname once. Lines that do not parse as URLs are skipped.
func ParseWayback(b []byte) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.Contains(line, "://") {
			line = "http://" + line
		}
		u, err := url.Parse(line)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, Finding{Name: host, Source: "wayback"})
	}
	return out
}
